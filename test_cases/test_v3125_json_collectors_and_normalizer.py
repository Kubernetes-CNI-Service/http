#!/usr/bin/env python3
"""v3.1.25 independent verification suite for JSON normalizer/projection, IB R25-20/35/36,
Issue Tracker OCP-25-02/04, and Topology Refresh R25-34/36 + Codex R26.
"""

from __future__ import annotations

import ast
import copy
import hashlib
from importlib.util import module_from_spec, spec_from_file_location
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
import threading
import time
import types
from typing import Any
import unittest

import openpyxl
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from monitor.tools import legacy_projection_adapter, nvue_json_normalizer  # noqa: E402
from test_cases.issue_tracker_template import TEMPLATE  # noqa: E402
from test_cases.test_ib_analysis_domain import IBDIAGNET_ROOT, isolated_tool_imports  # noqa: E402
from ztp.tools import ib_topology_provenance  # noqa: E402


def _owned_tmp_base() -> Path | None:
    raw = os.environ.get("HTTP_TEST_OWNED_ROOT") or os.environ.get("TMPDIR")
    if raw:
        cand = Path(raw)
        if cand.is_dir():
            return cand
    return None


def _load_script_module(mod_name: str, path: Path):
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None
    module = module_from_spec(spec)
    sys.modules[mod_name] = module
    spec.loader.exec_module(module)
    return module


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _write_tar_gz(path: Path, members: dict[str, bytes], *, mtime: int = 1798156800) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(path, "w:gz") as tf:
        for name, data in sorted(members.items()):
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            info.mtime = mtime
            info.mode = 0o644
            tf.addfile(info, io.BytesIO(data))
    return path


def _write_xlsx_workbook(path: Path, sheets: list[tuple[str, list[tuple | list]]]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    wb = openpyxl.Workbook()
    try:
        wb.remove(wb.active)
        for name, rows in sheets:
            ws = wb.create_sheet(name)
            for row in rows:
                ws.append(list(row))
        wb.save(path)
    finally:
        wb.close()
    return path


def _write_cvt_sidecar(cvt_path: Path, work_root: Path, *, inventory_text: str) -> None:
    roles_dir = work_root / f".prov-{cvt_path.stem}"
    roles_dir.mkdir(parents=True, exist_ok=True)
    p2p_file = roles_dir / "p2p.xlsx"
    p2p_file.write_bytes(b"v3125-p2p-seed")
    inv_file = roles_dir / "01-inventory.log"
    inv_file.write_text(inventory_text, encoding="utf-8")
    pm_file = roles_dir / "02-port-mapping.log"
    pm_file.write_text("# port map\n", encoding="utf-8")
    sp_file = roles_dir / "03-splitter.log"
    sp_file.write_text("# splitter\n", encoding="utf-8")
    tpl_file = roles_dir / "cvt-template.xlsx"
    tpl_file.write_bytes(b"v3125-cvt-template-seed")
    ib_topology_provenance.write_cvt_provenance(
        cvt_path,
        {
            "p2p": p2p_file,
            "inventory": inv_file,
            "port_map": pm_file,
            "splitter": sp_file,
            "converter": ROOT / "ztp/config/nvos/template/P2P/p2p-to-validation.py",
            "topology_rules": ROOT / "ztp/tools/topology_rules.py",
            "cvt_template": tpl_file,
        },
    )


class V3125NormalizerAndProjectionLayerTests(unittest.TestCase):
    """Contract 1 (`R25-19`): Layer-2 `nvue_json_normalizer.py` & Layer-3 `legacy_projection_adapter.py`."""

    def test_four_layer_separation_ast_imports_and_zero_cli_coupling(self) -> None:
        norm_path = ROOT / "monitor/tools/nvue_json_normalizer.py"
        proj_path = ROOT / "monitor/tools/legacy_projection_adapter.py"

        forbidden_layer_modules = {
            "argparse",
            "health_classifier",
            "switch_health",
            "generate_monitor_html",
            "openpyxl",
            "xlsxwriter",
            "pandas",
        }

        for mod_path, allow_internal in (
            (norm_path, set()),
            (proj_path, {"monitor.tools.nvue_json_normalizer"}),
        ):
            tree = ast.parse(mod_path.read_text(encoding="utf-8"), filename=str(mod_path))
            imported: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        imported.add(alias.name)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    imported.add(node.module)
            for bad in forbidden_layer_modules:
                self.assertNotIn(bad, imported, f"{mod_path.name} must not import {bad}")
            repo_imports = {
                m for m in imported
                if m.startswith(("monitor.", "tools.", "ztp."))
            }
            self.assertEqual(allow_internal, repo_imports, f"unexpected cross-layer imports in {mod_path.name}")

    def test_minimal_fact_sample_dual_lldp_rt_65000_3_fec_off_dup_key_dom_alarm_fdb_and_cache(self) -> None:
        # 1) Strict duplicate JSON key rejection
        with self.assertRaises(nvue_json_normalizer.DuplicateJsonKeyError):
            nvue_json_normalizer.loads_strict_json('{"swp1": {"mtu": 9000}, "swp1": {"mtu": 1500}}')

        with self.assertRaises(nvue_json_normalizer.DuplicateJsonKeyError):
            nvue_json_normalizer.normalize_switch_facts(
                {"nv show interface -o json": '{"swp1": {}, "swp1": {}}'},
                canonical_id="eth-leaf01",
                strict_duplicate_keys=True,
            )

        non_strict_dup = nvue_json_normalizer.normalize_switch_facts(
            {"nv show interface -o json": '{"swp1": {}, "swp1": {}}'},
            canonical_id="eth-leaf01",
            strict_duplicate_keys=False,
        )
        self.assertIn("nv show interface -o json:swp1", non_strict_dup.collection_quality["duplicate_json_keys_rejected"])
        self.assertIn("nv show interface -o json", non_strict_dup.collection_quality["failed_commands"])

        # 2) Minimal complete fact sample:
        #    - dual LLDP neighbors on swp1
        #    - integer sexagesimal YAML-coerced EVPN route-target 3900003 -> "65000:3"
        #    - boolean fec: False on swp1-2 -> "off"
        #    - native optical DOM alarm (rx-los + -inf dBm -> alarm=True, rx_no_light)
        #    - bridge_fdb filtering (unicast dynamic + single-slave bond1 -> swp3; VTEP/static/multicast excluded)
        sample_bundle = {
            "device": {
                "hostname": "ETH-Leaf01.dc1.example",
                "platform": "SN5600",
                "os_version": "5.11.0",
                "uptime_seconds": 3600,
            },
            "commands": {
                "nv config show": [
                    {
                        "set": {
                            "vrf": {
                                "TENANT_A": {
                                    "router": {
                                        "bgp": {
                                            "address-family": {
                                                "ipv4-unicast": {
                                                    "route-export": {
                                                        "to-evpn": {
                                                            "route-target": {
                                                                3900003: {},  # 65000 * 60 + 3 -> "65000:3"
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            },
                            "interface": {
                                "swp1-2": {"link": {"fec": False}},
                                "bond1": {"bond": {"member": {"swp3": {}}}},
                            },
                        }
                    }
                ],
                "nv show interface -o json": json.dumps({
                    "swp1": {
                        "link": {
                            "admin-status": "up",
                            "oper-status": "up",
                            "speed": "400G",
                            "mtu": 9216,
                            "carrier-transitions": 2,
                            "oper-status-last-change": "2026-12-24 10:15:00",
                            "phy": {"effective-ber": "1e-15", "effective-errors": 0},
                            "stats": {"ecn-marked-packets": 5, "pfc-rx": 0, "pfc-tx": 1},
                        }
                    },
                    "swp2": {
                        "link": {
                            "admin-status": "up",
                            "oper-status": "down",
                            "speed": "400G",
                            "mtu": 9216,
                        }
                    },
                }),
                "lldpcli -f json show neighbors details": json.dumps({
                    "lldp": {
                        "interface": [
                            {"swp1": {"chassis": {"gpu-node01": {"id": {"type": "mac", "value": "02:11:22:33:44:01"}, "descr": "Ubuntu"}}, "port": {"id": {"type": "ifname", "value": "eth0"}}, "rid": "1"}},
                            {"swp1": {"chassis": {"dpu-node01": {"id": {"type": "mac", "value": "02:11:22:33:44:02"}, "descr": "BF3"}}, "port": {"id": {"type": "ifname", "value": "oob_net0"}}, "rid": "2"}},
                        ]
                    }
                }),
                "nv show platform transceiver detail -o json": json.dumps({
                    "swp2": {
                        "present": True,
                        "vendor": "NVIDIA",
                        "part-number": "MMA4Z00-NS400",
                        "serial-number": "MT2612X00099",
                        "temperature": {"temperature": "62.5 C", "high-alarm-threshold": "75.0 C"},
                        "channel-1": {
                            "rx-power": {"power": "0.00 mW / -inf dBm", "rx-los": True, "low-alarm-threshold": "0.10 mW / -10.0 dBm"},
                            "tx-power": {"power": "1.20 mW / 0.79 dBm"},
                        },
                    }
                }),
                "bridge -j fdb show": json.dumps([
                    {"ifname": "swp1", "mac": "02:aa:bb:cc:dd:01", "vlan": 100, "state": "reachable"},
                    {"ifname": "bond1", "mac": "02:aa:bb:cc:dd:03", "vlan": 200, "state": "reachable"},
                    {"ifname": "swp1", "mac": "01:00:5e:00:00:01", "vlan": 100, "state": "reachable"},  # multicast -> drop
                    {"ifname": "swp1", "mac": "02:aa:bb:cc:dd:99", "vlan": 100, "state": "permanent"},  # static -> drop
                    {"ifname": "vxlan48", "mac": "02:aa:bb:cc:dd:88", "dst": "10.0.0.9"},  # remote VTEP -> drop
                ]),
            },
        }

        snap = nvue_json_normalizer.normalize_switch_facts(sample_bundle, collected_epoch=1798156800)
        self.assertEqual("eth-leaf01", snap.device["canonical_id"])
        self.assertEqual({"TENANT_A": ["65000:3"]}, snap.config_projection_safe["vrf_route_targets_str_keys"])
        self.assertEqual({"swp1": "off", "swp2": "off"}, snap.config_projection_safe["port_fec_mode"])

        # Dual LLDP neighbors preserved on swp1
        self.assertEqual(2, len(snap.interfaces["swp1"]["lldp_neighbors"]))
        lldp_obs = legacy_projection_adapter.project_to_lldp_observations(snap)
        self.assertEqual(2, len(lldp_obs))
        self.assertEqual(["gpu-node01", "dpu-node01"], [o["remote_host"] for o in lldp_obs])
        self.assertEqual([0, 1], [o["neighbor_index"] for o in lldp_obs])
        self.assertEqual([2, 2], [o["neighbor_count"] for o in lldp_obs])

        # Native optical DOM alarm on swp2
        xcvr2 = snap.interfaces["swp2"]["transceiver"]
        self.assertTrue(xcvr2["present"])
        self.assertEqual(62.5, xcvr2["temperature_c"])
        self.assertTrue(xcvr2["native_flags"]["alarm"])
        self.assertIn("rx_los", xcvr2["native_flags"]["raw_reason"])
        self.assertIn("rx_no_light", xcvr2["native_flags"]["raw_reason"])

        # Bridge FDB unicast dynamic + single-slave bond resolution
        self.assertEqual(
            [
                {"port": "swp1", "mac": "02:aa:bb:cc:dd:01", "vlan": 100, "source": "bridge_fdb_json"},
                {"port": "swp3", "mac": "02:aa:bb:cc:dd:03", "vlan": 200, "source": "bridge_fdb_json"},
            ],
            snap.bridge_fdb,
        )

        # Layer-3 projections: feedback config map, legacy .info sections, and SPX .link CSV rows
        fb_cfg = legacy_projection_adapter.project_to_feedback_config_map(snap)
        rt_map = fb_cfg["vrf"]["TENANT_A"]["router"]["bgp"]["address-family"]["ipv4-unicast"]["route-export"]["to-evpn"]["route-target"]
        self.assertIn("65000:3", rt_map)
        self.assertEqual("off", fb_cfg["interface"]["swp1"]["link"]["fec"])
        self.assertEqual("off", fb_cfg["interface"]["swp2"]["link"]["fec"])

        info_secs = legacy_projection_adapter.project_to_legacy_info_sections(snap)
        self.assertIn("# Execute Command: nv config show", info_secs)
        self.assertIn("65000:3", info_secs["nv config show"])
        link_rows = legacy_projection_adapter.project_to_legacy_link_csv_rows(snap)
        self.assertEqual(2, len(link_rows))
        self.assertEqual("gpu-node01", link_rows[0]["Peer"])

        # Versioned 0600 fact-cache build & hit
        with tempfile.TemporaryDirectory(dir=_owned_tmp_base(), prefix="v3125-fcache-") as tmp:
            proj = Path(tmp) / "proj"
            json_safe_bundle = copy.deepcopy(sample_bundle)
            json_safe_bundle["commands"]["nv config show -o json"] = json.dumps([
                {
                    "set": {
                        "vrf": {
                            "TENANT_A": {
                                "router": {
                                    "bgp": {
                                        "address-family": {
                                            "ipv4-unicast": {
                                                "route-export": {
                                                    "to-evpn": {"route-target": {"65000:3": {}}}
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        },
                        "interface": {"swp1-2": {"link": {"fec": False}}},
                    }
                }
            ])
            json_safe_bundle["commands"].pop("nv config show", None)
            arch = _write_tar_gz(
                proj / "20261225-0100-prod.tar.gz",
                {
                    "collection.json": b'{"collected_at": "2026-12-25T01:00:00Z"}\n',
                    "eth-leaf01.json": json.dumps(json_safe_bundle).encode("utf-8"),
                },
            )
            built = nvue_json_normalizer.load_or_build_fact_cache(proj, "prod", arch)
            self.assertFalse(built.cache_hit)
            self.assertEqual(0o600, stat.S_IMODE(built.cache_path.stat().st_mode))
            hit = nvue_json_normalizer.load_or_build_fact_cache(proj, "prod", arch)
            self.assertTrue(hit.cache_hit)
            self.assertEqual(["65000:3"], hit.devices["eth-leaf01"].config_projection_safe["vrf_route_targets_str_keys"]["TENANT_A"])


class V3125IbArchiveIntegrityAndLooseGuidTests(unittest.TestCase):
    """Contract 2 (`R25-20`, `R25-35`, `R25-36`, Codex R26 §二.1): IB `.aports`/`.pm_agg` guards & PortGUID `Loose_Matching_Links`."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir=_owned_tmp_base(), prefix="v3125-ib-")
        self.addCleanup(self._tmp.cleanup)
        self.workdir = Path(self._tmp.name).resolve()

    def _base_xdr_members(self, *, sw_model: str = "Q3400_RA", plane_suffix: str = "U1") -> dict[str, bytes]:
        g_sw = "0x0200000000001001"
        g_hca = "0x4813890300aa0001"
        db_csv = (
            "START_NODES\n"
            "NodeGUID,NodeType,NodeDesc,SystemImageGUID\n"
            f"{g_sw},2,MF0;ew-leaf01:{sw_model}/{plane_suffix},{g_sw}\n"
            f"{g_hca},1,srv01 mlx5_0,{g_hca}\n"
            "END_NODES\n"
        )
        net_dump = (
            f'"MF0;ew-leaf01:{sw_model}/{plane_suffix}", Mellanox, {g_sw}, LID 11\n'
            "# : IB# : Sta : PhysSta : MTU : LWA : LSA : FEC mode : Retran : Neighbor Guid : N# : NLID : Neighbor Description\n"
            f'sw1p1 : 1 : ACT : LINK UP : 5 : 4x : 200 : RS : NO-RTR : {g_hca} : 1 : 101 : "srv01 mlx5_0"\n'
        )
        ext = (
            "Ty : # : #IB : GUID : LID : Sta : PhysSta : LWA : LSA : Conn LID (#) : "
            "FEC mode : RTR : Raw BER : Effective BER : Symbol BER : Symbol Err : Effective Err : Node Desc\n"
            f'SW : sw1p1 : 1 : {g_sw} : 11 : ACT : LINK UP : 4x : 200 : 101 : RS : NO-RTR : 1e-12 : 1e-17 : 1e-18 : 0 : 0 : "MF0;ew-leaf01:{sw_model}/{plane_suffix}"\n'
        )
        return {
            "ibdiagnet2/ibdiagnet2.db_csv": db_csv.encode("utf-8"),
            "ibdiagnet2/ibdiagnet2.net_dump": net_dump.encode("utf-8"),
            "ibdiagnet2/ibdiagnet2.net_dump_ext": ext.encode("utf-8"),
        }

    def test_r25_20_xdr_aports_missing_empty_corrupt_raises_and_pm_agg_dual_missing_sets_unavailable(self) -> None:
        with isolated_tool_imports(IBDIAGNET_ROOT) as load:
            snapshot_mod = load("lib.snapshot")
            conn_mod = load("lib.connection")
            errors_mod = load("lib.link_errors")
            topo_mod = load("lib.topology")

            self.assertTrue(issubclass(snapshot_mod.DataIncompleteError, ValueError))
            self.assertIs(topo_mod.DataIncompleteError, snapshot_mod.DataIncompleteError)

            # 1) Missing .aports on Q3400*, QM97*, and multi-plane /U2 -> raises DataIncompleteError bound to raw_archive_sha256
            for label, members in (
                ("q3400_missing", self._base_xdr_members(sw_model="Q3400_RA", plane_suffix="U1")),
                ("qm97_missing", self._base_xdr_members(sw_model="QM9700", plane_suffix="U1")),
                ("multiplane_u2_missing", self._base_xdr_members(sw_model="MQM9700", plane_suffix="U2")),
            ):
                with self.subTest(case=label):
                    tgz = _write_tar_gz(self.workdir / f"{label}.tgz", members)
                    expected_sha = _sha256_file(tgz)
                    with self.assertRaises(snapshot_mod.DataIncompleteError) as ctx:
                        with snapshot_mod.open_snapshot(tgz):
                            pass
                    self.assertEqual(expected_sha, ctx.exception.raw_archive_sha256)

            # 2) Empty (0-byte) and corrupt .aports -> raises DataIncompleteError
            for bad_label, bad_aports in (
                ("zero_byte", b""),
                ("nul_binary", b"APort=1\x00corrupt\n"),
                ("bad_utf8", b"\xff\xfe\xfd"),
                ("truncated_section", b"START_APORTS\nNodeGUID,APort\n0x1,1\n"),
                (
                    "truncated_ibdiag_tree",
                    b"# This database file was automatically generated by IBDIAG\n"
                    b"System GUID: 0x2cb1b70300300580\t(ew-leaf011.sharonai.au)\n"
                    b"\tAPort 1 Aggregated label: sw1p1\n"
                    b"\t\t\tsw1p1pl1: ACT PortGuid: 0x2cb1b70300300580 NodeGuid: 0x2cb1b70300300580 Port: 1, 1x200\n",
                ),
                ("garbage_lines", b"@@@ NOT AN APORT FILE @@@\n"),
            ):
                with self.subTest(bad_aports=bad_label):
                    members = self._base_xdr_members(sw_model="Q3400_RA")
                    members["ibdiagnet2/ibdiagnet2.aports"] = bad_aports
                    tgz_bad = _write_tar_gz(self.workdir / f"aports_{bad_label}.tgz", members)
                    with self.assertRaises(snapshot_mod.DataIncompleteError):
                        with snapshot_mod.open_snapshot(tgz_bad):
                            pass

            # 2b) Real IBDIAGNET 2.27 hierarchical `System GUID:` + `APort N Aggregated label:` + `Errors:` + `# File closed at :` passes!
            real_tree_members = self._base_xdr_members(sw_model="Q3400_RA")
            real_tree_members["ibdiagnet2/ibdiagnet2.aports"] = (
                b"# This database file was automatically generated by IBDIAG\n"
                b"System GUID: 0x0200000000001001\t(ew-leaf01.aus02.sharonai.au)\n"
                b"\tAPort 1 Aggregated label: sw1p1\n"
                b"\t\t\tsw1p1pl1: ACT PortGuid: 0x0200000000001001 NodeGuid: 0x0200000000001001 Port: 1, 1x200, MTU 5, VLCAP 4\n"
                b"\t\t\tsw1p1pl2: INI PortGuid: 0x0200000000001021 NodeGuid: 0x0200000000001021 Port: 1, 1x200, MTU 5, VLCAP 4\n"
                b"\t\tErrors:\n"
                b"\t\t\tAPort's attribute Port State is not equal on all planes: [ACT, INI]\n"
                b"# File closed at : 2026-12-22 09:28:33 UTC +0000\n"
            )
            real_tree_members["ibdiagnet2/ibdiagnet2.pm_agg"] = (
                b"--------------------------------------------------------------------------------------------------------------\n"
                b"APort=1 Host=ew-leaf01.aus02.sharonai.au Label=sw1p1 Lid=0x0003 SystemGUID=0x0200000000001001\n"
                b"--------------------------------------------------------------------------------------------------------------\n"
                b"link_down_counter1=0x00000000\n"
                b"link_error_recovery_counter1=0x00000002\n"
            )
            real_tree_tgz = _write_tar_gz(self.workdir / "xdr_real_ibdiag227.tgz", real_tree_members)
            with snapshot_mod.open_snapshot(real_tree_tgz) as ibdir_rt:
                parsed_aports = snapshot_mod.parse_aports_file(ibdir_rt / "ibdiagnet2.aports")
                self.assertEqual(1, len(parsed_aports))
                self.assertEqual("sw1p1", parsed_aports[0]["Label"])
                pm_rt = conn_mod.inspect_pm_counter_source(ibdir_rt)
                self.assertEqual("pm_agg", pm_rt["counter_source"])
                self.assertEqual(1, pm_rt["error_port_count"])

            # 3) NDR single-plane (`MQM9700/U1`) legitimately has NO .aports -> passes!
            #    AND when both .pm_agg and PM_INFO are absent -> counter_source == "unavailable", NEVER healthy!
            ndr_members = self._base_xdr_members(sw_model="MQM9700", plane_suffix="U1")
            ndr_tgz = _write_tar_gz(self.workdir / "ndr_no_aports_no_pm.tgz", ndr_members)
            ndr_sha = _sha256_file(ndr_tgz)
            with snapshot_mod.open_snapshot(ndr_tgz) as ibdir:
                act_ndr = topo_mod.build_actual_links(ibdir)
                self.assertEqual(ndr_sha, act_ndr.raw_archive_sha256)
                self.assertEqual("unavailable", act_ndr.counter_source)
                self.assertEqual(1, len(act_ndr.links))

                pm_info = conn_mod.inspect_pm_counter_source(ibdir)
                self.assertEqual("unavailable", pm_info["counter_source"])
                self.assertIsNone(pm_info["counters_healthy"])
                self.assertIsNone(pm_info["error_port_count"])

                all_links = errors_mod.build_all_links(ibdir)
                self.assertEqual("unavailable", all_links.attrs["counter_source"])
                self.assertIsNone(all_links.attrs["counters_healthy"])

            # 4) PM_INFO fallback -> "db_csv_pm_info_fallback"; valid .pm_agg -> "pm_agg"
            fb_members = self._base_xdr_members(sw_model="Q3400_RA")
            fb_members["ibdiagnet2/ibdiagnet2.aports"] = b"APort=1 Host=ew-leaf01 Label=sw1p1\n"
            fb_members["ibdiagnet2/ibdiagnet2.db_csv"] += (
                b"START_PM_INFO\n"
                b"NodeGUID,PortNumber,LinkDownedCounterExt,PortRcvErrorsExt\n"
                b"0x0200000000001001,1,0,0\n"
                b"END_PM_INFO\n"
            )
            fb_tgz = _write_tar_gz(self.workdir / "xdr_pm_fallback.tgz", fb_members)
            with snapshot_mod.open_snapshot(fb_tgz) as ibdir_fb:
                pm_fb = conn_mod.inspect_pm_counter_source(ibdir_fb)
                self.assertEqual("db_csv_pm_info_fallback", pm_fb["counter_source"])
                self.assertIs(True, pm_fb["counters_healthy"])

            agg_members = dict(fb_members)
            agg_members["ibdiagnet2/ibdiagnet2.pm_agg"] = (
                b"APort=1 Host=ew-leaf01 Label=sw1p1 Lid=0xb\n"
                b"link_downed_counter_extended0=0\n"
                b"port_rcv_errors_extended0=0\n"
            )
            agg_tgz = _write_tar_gz(self.workdir / "xdr_pm_agg.tgz", agg_members)
            with snapshot_mod.open_snapshot(agg_tgz) as ibdir_agg:
                pm_agg = conn_mod.inspect_pm_counter_source(ibdir_agg)
                self.assertEqual("pm_agg", pm_agg["counter_source"])
                self.assertIs(True, pm_agg["counters_healthy"])

    def test_r25_35_36_portguid_loose_matching_iron_law_tmp_log_and_single_guid_provenance_invalidation(self) -> None:
        project = self.workdir / "DAY0-Prepare/site-r2535"
        out_p2p = project / "99-output-p2p"
        out_mon = project / "99-output-monitor"
        out_p2p.mkdir(parents=True)
        out_mon.mkdir(parents=True)

        cvt_path = out_p2p / "r2535-cvt.xlsx"
        _write_xlsx_workbook(
            cvt_path,
            [
                (
                    "Nodes",
                    [
                        ("FabricId", "Rack", "Unit", "NodeName", "NodeType", "NodeModel", "ServerProfile", "Managed"),
                        ("fab1", "R01", 41, "ew-spine01", "switch", "Q3400_RA", "", "yes"),
                        ("fab1", "R01", 40, "ew-leaf01", "switch", "Q3400_RA", "", "yes"),
                        ("fab1", "R02", 10, "gpu-exact-01", "host", "GB300", "GB300_CX8", "no"),
                        ("fab1", "R02", 11, "gpu-factory-02", "host", "GB300", "GB300_CX8", "no"),
                        ("fab1", "R02", 12, "gpu-wrongdev-03", "host", "GB300", "GB300_CX8", "no"),
                        ("fab1", "R02", 13, "gpu-other-99", "host", "GB300", "GB300_CX8", "no"),
                        ("fab1", "R02", 14, "gpu-samehost-04", "host", "GB300", "GB300_CX8", "no"),
                        ("fab1", "R02", 15, "gpu-noguid-05", "host", "GB300", "GB300_CX8", "no"),
                        ("fab1", "R02", 16, "gpu-down-06", "host", "GB300", "GB300_CX8", "no"),
                    ],
                ),
                ("DC Floor Layout", [("DataHall", "ScalableUnit", "Rack"), ("DH1", "SU1", "R01"), ("DH1", "SU1", "R02")]),
                (
                    "Links",
                    [
                        ("Protocol", "A-Node", "A-Port", "Z-Node", "Z-Port", "Source-Ref"),
                        # 1) SW-SW link with wrong peer switch name -> Iron Law: MUST be Miswired_Links, NEVER Loose_Matching_Links!
                        ("ib", "ew-leaf01", "sw1p1", "ew-spine01", "sw1p1", "SW!1"),
                        # 2) Uninitialized `scout` with exact registered PortGUID -> Loose_Matching_Links (Actual_DstDevice stays "scout"!)
                        ("ib", "ew-leaf01", "sw2p1", "gpu-exact-01", "G1", "H!1"),
                        # 3) Uninitialized `MT4129 ConnectX-7` with exact registered PortGUID -> Loose_Matching_Links
                        ("ib", "ew-leaf01", "sw3p1", "gpu-factory-02", "G1", "H!2"),
                        # 4) `scout` reporting PortGUID owned by `gpu-other-99:G1` -> Miswired_Links (wrong device)
                        ("ib", "ew-leaf01", "sw4p1", "gpu-wrongdev-03", "G1", "H!3"),
                        # 5) `localhost` reporting PortGUID owned by `gpu-samehost-04:G2` on expected `G1` -> Miswired_Links (same host wrong port)
                        ("ib", "ew-leaf01", "sw5p1", "gpu-samehost-04", "G1", "H!4"),
                        # 6) `scout` on `gpu-noguid-05:G1` (host has NO guid in 04-host-interfaces.csv) -> Undefined_Links (PENDING_HOST_OS)!
                        ("ib", "ew-leaf01", "sw6p1", "gpu-noguid-05", "G1", "H!5"),
                        # 7) Physical DOWN port -> Down_Links
                        ("ib", "ew-leaf01", "sw7p1", "gpu-down-06", "G1", "H!6"),
                    ],
                ),
                (
                    "Server Profile",
                    [
                        ("ServerProfile", "PhysicalPort", "RDMAName", "CustomNICName", "NICOSName", "PCIAddress"),
                        ("GB300_CX8", "G1", "mlx5_0", "", "ibp3s0", "0000:03:00.0"),
                        ("GB300_CX8", "G2", "mlx5_1", "", "ibP2p3s0", "0002:03:00.0"),
                    ],
                ),
            ],
        )
        _write_cvt_sidecar(
            cvt_path,
            self.workdir,
            inventory_text="[IB-SW]\new-*\n[GB300]\ngpu-*\n",
        )

        # Write 9-column 04-host-interfaces.csv with optional `guid` column
        # (also includes all-zero GUID and switch GUID which MUST be rejected!)
        host_csv = project / "04-host-interfaces.csv"
        host_csv.write_text(
            "source,hostname,sn,interface,mac,ip,bond_master,timestamp,guid\n"
            "manual,ew-spine01,SN-SW,sw1p1,,,,2026-12-25T00:00:00Z,0x0200000000009999\n"
            "bcm,gpu-exact-01,SN01,mlx5_0,02:00:00:00:01:01,,,2026-12-25T00:00:00Z,0x4813890300111111\n"
            "bcm,gpu-factory-02,SN02,G1,02:00:00:00:01:02,,,2026-12-25T00:00:00Z,0x4813890300222222\n"
            "bcm,gpu-other-99,SN99,mlx5_0,02:00:00:00:01:99,,,2026-12-25T00:00:00Z,0x4813890300999999\n"
            "bcm,gpu-samehost-04,SN04,mlx5_0,02:00:00:00:01:04,,,2026-12-25T00:00:00Z,0x4813890300440000\n"
            "bcm,gpu-samehost-04,SN04,mlx5_1,02:00:00:00:01:14,,,2026-12-25T00:00:00Z,0x4813890300440030\n"
            "bcm,gpu-noguid-05,SN05,eth0,02:00:00:00:01:05,,,2026-12-25T00:00:00Z,0x0000000000000000\n",
            encoding="utf-8",
        )

        g_leaf = "0x0200000000001001"
        g_rogue_sw = "0x0200000000009999"
        db_csv_lines = [
            "START_NODES",
            "NodeGUID,NodeType,NodeDesc,SystemImageGUID",
            f"{g_leaf},2,MF0;ew-leaf01:Q3400_RA/U1,{g_leaf}",
            f"{g_rogue_sw},2,MF0;ew-rogue-spine:Q3400_RA/U1,{g_rogue_sw}",
            "0x4813890300111111,1,scout ibp3s0,0x4813890300111111",
            "0x4813890300222222,1,MT4129 ConnectX-7,0x4813890300222222",
            "0x4813890300999999,1,scout ibp3s0,0x4813890300999999",
            "0x4813890300440030,1,localhost ibp3s0,0x4813890300440030",
            "0x4813890300555555,1,scout ibp3s0,0x4813890300555555",
            "END_NODES",
        ]
        net_dump_lines = [
            f'"MF0;ew-leaf01:Q3400_RA/U1", Mellanox, {g_leaf}, LID 11',
            "# : IB# : Sta : PhysSta : MTU : LWA : LSA : FEC mode : Retran : Neighbor Guid : N# : NLID : Neighbor Description",
            f'sw1p1 : 1 : ACT : LINK UP : 5 : 4x : 200 : RS : NO-RTR : {g_rogue_sw} : sw1p1 : 21 : "MF0;ew-rogue-spine:Q3400_RA/U1"',
            'sw2p1 : 2 : ACT : LINK UP : 5 : 4x : 200 : RS : NO-RTR : 0x4813890300111111 : 1 : 101 : "scout ibp3s0"',
            'sw3p1 : 3 : ACT : LINK UP : 5 : 4x : 200 : RS : NO-RTR : 0x4813890300222222 : 1 : 102 : "MT4129 ConnectX-7"',
            'sw4p1 : 4 : ACT : LINK UP : 5 : 4x : 200 : RS : NO-RTR : 0x4813890300999999 : 1 : 103 : "scout ibp3s0"',
            'sw5p1 : 5 : ACT : LINK UP : 5 : 4x : 200 : RS : NO-RTR : 0x4813890300440030 : 1 : 104 : "localhost ibp3s0"',
            'sw6p1 : 6 : ACT : LINK UP : 5 : 4x : 200 : RS : NO-RTR : 0x4813890300555555 : 1 : 105 : "scout ibp3s0"',
            'sw7p1 : 7 : DOWN : POLLING : 5 : 4x : 200 : RS : NO-RTR : : : 0 : ""',
            f'"MF0;ew-rogue-spine:Q3400_RA/U1", Mellanox, {g_rogue_sw}, LID 21',
            "# : IB# : Sta : PhysSta : MTU : LWA : LSA : FEC mode : Retran : Neighbor Guid : N# : NLID : Neighbor Description",
            f'sw1p1 : 1 : ACT : LINK UP : 5 : 4x : 200 : RS : NO-RTR : {g_leaf} : sw1p1 : 11 : "MF0;ew-leaf01:Q3400_RA/U1"',
        ]
        ext_lines = [
            "Ty : # : #IB : GUID : LID : Sta : PhysSta : LWA : LSA : Conn LID (#) : "
            "FEC mode : RTR : Raw BER : Effective BER : Symbol BER : Symbol Err : Effective Err : Node Desc",
            *[
                f'SW : sw{i}p1 : {i} : {g_leaf} : 11 : {"DOWN" if i == 7 else "ACT"} : {"POLLING" if i == 7 else "LINK UP"} : '
                f'4x : 200 : {0 if i == 7 else 100 + i} : RS : NO-RTR : 1e-12 : 1e-17 : 1e-18 : 0 : 0 : "MF0;ew-leaf01:Q3400_RA/U1"'
                for i in range(1, 8)
            ],
        ]
        tgz_path = _write_tar_gz(
            out_p2p / "20261225-0200-prod-0123456789abcdef_ufm01_ibdiagnet2.tgz",
            {
                "ibdiagnet2/ibdiagnet2.aports": b"APort=1 Host=ew-leaf01 Label=sw1p1\n",
                "ibdiagnet2/ibdiagnet2.db_csv": ("\n".join(db_csv_lines) + "\n").encode("utf-8"),
                "ibdiagnet2/ibdiagnet2.net_dump": ("\n".join(net_dump_lines) + "\n").encode("utf-8"),
                "ibdiagnet2/ibdiagnet2.net_dump_ext": ("\n".join(ext_lines) + "\n").encode("utf-8"),
            },
        )
        report_xlsx = out_p2p / "20261225-0200-prod-0123456789abcdef_ufm01-ibdiagnet-topology-validation.xlsx"
        staged_tmp_json = self.workdir / ".staged-ib-cvt.1234abcd.tmp"

        validator_py = ROOT / "tools/ibdiagnet-analyze-tool/scripts/validate_ib_topology.py"
        proc = subprocess.run(
            [
                sys.executable, "-B", str(validator_py),
                "--ibdiagnet", str(tgz_path),
                "--p2p", str(cvt_path),
                "--output", str(report_xlsx),
                "--payload-json", str(staged_tmp_json),
            ],
            cwd=ROOT, capture_output=True, text=True, timeout=60, check=False,
        )
        self.assertEqual(0, proc.returncode, proc.stdout + proc.stderr)
        # R25-36: hidden `.tmp` payload path logs `staged:` instead of `written:`!
        self.assertIn(f"CVT payload JSON staged: {staged_tmp_json}", proc.stdout)
        self.assertNotIn(f"CVT payload JSON written: {staged_tmp_json}", proc.stdout)

        wb = openpyxl.load_workbook(report_xlsx, data_only=True)
        try:
            for req_sheet in ("Matching_Links", "Loose_Matching_Links", "Down_Links", "Undefined_Links", "Miswired_Links"):
                self.assertIn(req_sheet, wb.sheetnames)
            self.assertNotIn("Missing_Links", wb.sheetnames)

            loose_rows = [list(r) for r in wb["Loose_Matching_Links"].iter_rows(values_only=True)]
            loose_hdr = loose_rows[0]
            loose_by_ref = {r[-1]: dict(zip(loose_hdr, r)) for r in loose_rows[1:]}
            self.assertEqual({"H!1", "H!2"}, set(loose_by_ref.keys()))
            # Actual_DstDevice MUST retain observed uninitialized name ("scout" / "MT4129 ConnectX-7")!
            self.assertEqual("gpu-exact-01", loose_by_ref["H!1"]["Expected_DstDevice"])
            self.assertEqual("scout", loose_by_ref["H!1"]["Actual_DstDevice"])
            self.assertEqual("0x4813890300111111", loose_by_ref["H!1"]["Actual_DstGUID"])
            self.assertEqual("gpu-factory-02", loose_by_ref["H!2"]["Expected_DstDevice"])
            self.assertEqual("MT4129 ConnectX-7", loose_by_ref["H!2"]["Actual_DstDevice"])

            misw_rows = [list(r) for r in wb["Miswired_Links"].iter_rows(values_only=True)]
            misw_by_ref = {r[-1]: dict(zip(misw_rows[0], r)) for r in misw_rows[1:]}
            # SW!1 (SW-SW), H!3 (wrong host GUID), H!4 (same host wrong port GUID) -> Miswired_Links!
            self.assertEqual({"SW!1", "H!3", "H!4"}, set(misw_by_ref.keys()))
            self.assertIn("gpu-other-99", str(misw_by_ref["H!3"]["Suggested_Action"]))
            self.assertIn("gpu-samehost-04", str(misw_by_ref["H!4"]["Suggested_Action"]))

            undef_rows = [list(r) for r in wb["Undefined_Links"].iter_rows(values_only=True)]
            undef_by_ref = {r[-1]: dict(zip(undef_rows[0], r)) for r in undef_rows[1:] if r[-1]}
            # H!5 (`gpu-noguid-05` has no registered HCA GUID) -> stays PENDING_HOST_OS!
            self.assertEqual({"H!5"}, set(undef_by_ref.keys()))
            self.assertEqual("PENDING_HOST_OS", undef_by_ref["H!5"]["Status"])

            down_rows = [list(r) for r in wb["Down_Links"].iter_rows(values_only=True)]
            self.assertEqual(["H!6"], [r[-1] for r in down_rows[1:]])
        finally:
            wb.close()

        # Codex R26 §二.1: Provenance is valid initially, and editing JUST ONE GUID in 04-host-interfaces.csv
        # (with identical .tgz and CVT bytes!) immediately invalidates read_report_provenance AND triggers batch recompute!
        prov_initial = ib_topology_provenance.read_report_provenance(report_xlsx)
        self.assertEqual(ib_topology_provenance.IB_VALIDATION_RULES_VERSION, prov_initial["validation_rules_version"])
        self.assertIn("host_interfaces_guid", prov_initial)

        analyzer_py = ROOT / "tools/ibdiagnet-analyze-tool/analyze.py"
        batch_skip = subprocess.run(
            [sys.executable, "-B", str(analyzer_py), str(out_p2p)],
            cwd=ROOT, capture_output=True, text=True, timeout=60, check=False,
        )
        self.assertEqual(0, batch_skip.returncode, batch_skip.stdout + batch_skip.stderr)
        self.assertIn("[SKIPPED]", batch_skip.stdout)

        # Flip 1 hex nibble on gpu-exact-01's GUID (`...111111` -> `...999999`? use `...111112`)
        host_csv.write_text(
            host_csv.read_text(encoding="utf-8").replace("0x4813890300111111", "0x4813890300111112"),
            encoding="utf-8",
        )
        with self.assertRaises(ib_topology_provenance.ProvenanceError):
            ib_topology_provenance.read_report_provenance(report_xlsx)

        batch_recompute = subprocess.run(
            [sys.executable, "-B", str(analyzer_py), str(out_p2p)],
            cwd=ROOT, capture_output=True, text=True, timeout=60, check=False,
        )
        self.assertEqual(0, batch_recompute.returncode, batch_recompute.stdout + batch_recompute.stderr)
        self.assertIn("[STALE]", batch_recompute.stdout)
        self.assertNotIn("[SKIPPED]", batch_recompute.stdout)


class V3125IssueTrackerSyncCompatibilityAndAsuTests(unittest.TestCase):
    """Contract 3 (`OCP-25-02` & `OCP-25-04`): `issue-tracker-sync.py` `A-SU` 0-write advisory & `Down_Links|Missing_Links`."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.sync_mod = _load_script_module(
            "v3125_issue_tracker_sync",
            ROOT / "monitor/issue-tracker/issue-tracker-sync.py",
        )
        cls.precheck_mod = _load_script_module(
            "v3125_format_precheck",
            ROOT / "monitor/issue-tracker/format_precheck.py",
        )

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir=_owned_tmp_base(), prefix="v3125-itsync-")
        self.addCleanup(self._tmp.cleanup)
        self.workdir = Path(self._tmp.name).resolve()

    def test_ocp_25_04_down_links_and_missing_links_dual_compatibility_loose_excluded_and_gap_split(self) -> None:
        # 1) Workbook reader: new `Down_Links` + `Loose_Matching_Links` vs historical `Missing_Links`
        eth_headers = [
            "ID", "SU/POD", "Device A", "Interface A", "Expected Device B", "Expected Interface B",
            "Status", "Detail", "Fix_Group", "Suggested_Action", "Source Ref",
        ]
        phys_down_row = ["100001", "SU1", "leaf01", "swp1", "gpu01", "eth0", "DOWN", "leaf01:swp1 is down", "", "", "L!2"]
        unverified_gap_row = ["100002", "SU1", "leaf02", "swp1", "gpu02", "eth0", "MISSING_DEVICE", "Switch not collected", "", "", "L!3"]
        miswired_hdr = [
            "ID", "SU/POD", "Device A", "Interface A", "Expected Device B", "Expected Interface B",
            "Actual Device", "Actual Interface", "Fix_Group", "Suggested_Action", "Source Ref",
        ]
        miswired_row = ["100003", "SU1", "leaf01", "swp2", "gpu01", "eth1", "gpu99", "eth1", "FIX-01", "Swap", "L!4"]
        loose_hdr = [
            "ID", "SU/POD", "SrcDevice", "SrcPort_Alias", "SrcPort",
            "Expected_DstDevice", "Expected_DstDevice_Alias", "Expected_DstPort_Alias", "Expected_DstPort",
            "Actual_DstDevice", "Actual_DstPort", "Actual_DstGUID", "Reason", "Source-Ref",
        ]
        loose_row = [
            "200001", "SU1", "ib-leaf01", "sw1p1", "sw1p1",
            "gpu01", "", "G1", "mlx5_0", "scout", "ibp3s0", "0x4813890300111111", "PortGUID matched", "CL!2",
        ]

        new_wb = _write_xlsx_workbook(
            self.workdir / "new-down-links.xlsx",
            [
                ("Summary", [("Metric", "Value")]),
                ("Matching_Links", [eth_headers]),
                ("Loose_Matching_Links", [loose_hdr, loose_row]),
                ("Down_Links", [eth_headers, phys_down_row, unverified_gap_row]),
                ("Miswired_Links", [miswired_hdr, miswired_row]),
            ],
        )
        old_wb = _write_xlsx_workbook(
            self.workdir / "old-missing-links.xlsx",
            [
                ("Summary", [("Metric", "Value")]),
                ("Matching_Links", [eth_headers]),
                ("Missing_Links", [eth_headers, phys_down_row, unverified_gap_row]),
                ("Miswired_Links", [miswired_hdr, miswired_row]),
            ],
        )

        res_new = self.sync_mod.read_validation_workbook_links(new_wb, domain="eth")
        res_old = self.sync_mod.read_validation_workbook_links(old_wb, domain="eth")

        # Exact same logical category & dedup keys across `Down_Links` and `Missing_Links`!
        self.assertEqual(res_old["down_links"], res_new["down_links"])
        self.assertEqual(1, len(res_new["physical_down_links"]))
        self.assertEqual(1, len(res_new["unverified_gap_links"]))
        self.assertEqual(1, len(res_new["loose_matching_links"]))
        # Fault ticket candidates include ONLY Miswired + physical_down (Loose_Matching_Links & unverified_gap excluded!)
        self.assertEqual(2, len(res_new["fault_ticket_rows"]))
        fault_keys = {r["dedup_key"] for r in res_new["fault_ticket_rows"]}
        self.assertIn("leaf01:swp1<->gpu01:eth0", fault_keys)
        self.assertIn("leaf01:swp2<->gpu01:eth1", fault_keys)
        self.assertNotIn("leaf02:swp1<->gpu02:eth0", fault_keys)
        self.assertNotIn("ib-leaf01:sw1p1<->gpu01:mlx5_0", fault_keys)

        # 2) JSON payload projection `lldpq_document`: accepts `down_links` + `loose_matching_links` AND legacy `missing_links`
        doc_new = self.sync_mod.lldpq_document(
            {
                "matching_links": [],
                "loose_matching_links": [
                    {
                        "device_a": "leaf01", "interface_a": "swp10",
                        "device_b": "gpu01", "interface_b": "eth0",
                        "status": "LOOSE_MATCH", "detail": "matched via FDB MAC",
                    }
                ],
                "miswired_links": [],
                "down_links": [
                    {
                        "device_a": "leaf01", "interface_a": "swp1",
                        "device_b": "gpu01", "interface_b": "eth1",
                        "status": "DOWN", "detail": "link down",
                    },
                    {
                        "device_a": "leaf02", "interface_a": "swp1",
                        "device_b": "gpu02", "interface_b": "eth0",
                        "status": "MISSING_DEVICE", "detail": "switch not collected",
                    },
                ],
            },
            1798156800.0,
        )
        by_port = {(r["local_device"], r["local_port"]): r for r in doc_new["rows"]}
        self.assertEqual("SUCCESS", by_port[("leaf01", "swp10")]["status"])
        self.assertEqual("FAILED", by_port[("leaf01", "swp1")]["status"])
        self.assertIn("Link Down", by_port[("leaf01", "swp1")]["connection_health"])
        self.assertEqual("NO INFO", by_port[("leaf02", "swp1")]["status"])

    def test_ocp_25_02_eth_cabling_asu_advisory_zero_batch_writes_and_optin_conflict_readback_safety(self) -> None:
        from ztp.tools import p2p_standardize

        proj = self.workdir / "DAY0-Prepare/site-asu"
        out_p2p = proj / "99-output-p2p"
        mon_dir = proj / "99-output-monitor"
        out_p2p.mkdir(parents=True)
        (mon_dir / "ethernet/issue-tracker").mkdir(parents=True)
        (proj / "02-devices_config.csv").write_text("hostname,type\nleaf1,eth\nleaf2,eth\n", encoding="utf-8")

        p2p_real = _write_xlsx_workbook(
            proj / "asu-p2p.xlsx",
            [("BasicData", [("SU/POD", "Hostname"), ("SU01", "leaf1"), ("SU02", "leaf2")])],
        )
        (proj / "p2p.xlsx").symlink_to(p2p_real.name)
        loc_payload = p2p_standardize.extract_basicdata_locations(
            p2p_real, expected_sha256=_sha256_file(p2p_real), devices_csv_path=proj / "02-devices_config.csv"
        )
        p2p_standardize.write_location_json(out_p2p / "asu-p2p-location.json", loc_payload)

        eth_tpl = copy.deepcopy(TEMPLATE["ETH Cabling"])
        headers = list(eth_tpl["headers"])
        idx_map = {h: i for i, h in enumerate(headers)}

        def _make_row(fid: str, su_val: str, a_dev: str, a_port: str, z_dev: str, status: str) -> list[str]:
            row = [""] * len(headers)
            row[idx_map["Fault ID"]] = fid
            row[idx_map["A-SU"]] = su_val
            row[idx_map["A-Node"]] = a_dev
            row[idx_map["A-Port"]] = a_port
            row[idx_map["Z-Node"]] = z_dev
            row[idx_map["Z-Port"]] = "eth0"
            row[idx_map["Status"]] = status
            return row

        def _make_fake_service(state: dict[str, Any]):
            state.setdefault("full_get_count", 0)
            state.setdefault("batch_update_calls", [])

            class _Exec:
                def __init__(self, fn):
                    self._fn = fn

                def execute(self):
                    return self._fn()

            class _Values:
                def get(self_v, *, spreadsheetId, range):
                    def _do_get():
                        rows = state["rows"]
                        if range.endswith("!A1"):
                            return {"values": [[rows[0][0]]]}
                        if range.endswith("!2:2"):
                            return {"values": [list(rows[1])]}
                        if range.endswith("!1:2"):
                            return {"values": [list(rows[0]), list(rows[1])]}
                        state["full_get_count"] += 1
                        snap = [list(r) for r in rows]
                        hook = state.get("on_full_get")
                        if callable(hook):
                            hook(state["full_get_count"], state)
                        return {"values": snap}
                    return _Exec(_do_get)

                def batchGet(self_v, *, spreadsheetId, ranges, **_kw):
                    def _do_bget():
                        return {
                            "valueRanges": [
                                {"range": r, "values": copy.deepcopy(state["rows"][:2])}
                                for r in ranges
                            ]
                        }
                    return _Exec(_do_bget)

                def batchUpdate(self_v, *, spreadsheetId, body):
                    def _do_bupd():
                        state["batch_update_calls"].append(copy.deepcopy(body))
                        if not state.get("suppress_apply"):
                            for upd in body.get("data", []):
                                m_r = int("".join(ch for ch in upd["range"].split("!")[1] if ch.isdigit()))
                                state["rows"][m_r - 1][idx_map["A-SU"]] = upd["values"][0][0]
                        hook = state.get("after_batch_update")
                        if callable(hook):
                            hook(state)
                        return {"totalUpdatedCells": len(body.get("data", []))}
                    return _Exec(_do_bupd)

            class _Spreadsheets:
                def get(self_s, *, spreadsheetId, **_kw):
                    return _Exec(lambda: {
                        "sheets": [{
                            "properties": {
                                "sheetId": 10,
                                "title": "ETH Cabling",
                                "gridProperties": {"rowCount": 100, "columnCount": 30},
                            }
                        }]
                    })

                def values(self_s):
                    return _Values()

            svc = types.SimpleNamespace(spreadsheets=lambda: _Spreadsheets())
            return svc

        # 1) Default automatic / cron mode (`allow_online_write=False`): `values.batchUpdate` count MUST be 0!
        st_default: dict[str, Any] = {
            "rows": [
                list(eth_tpl["title"]),
                headers,
                _make_row("NV30101", "", "leaf1", "swp1", "gpu01", "New"),
            ],
        }
        res_def = self.sync_mod.sync_eth_cabling_a_su(
            project=proj,
            spreadsheet_id="1" + "A" * 43,
            cabling_sheet="ETH Cabling",
            service=_make_fake_service(st_default),
            monitor_dir=mon_dir,
        )
        self.assertEqual("advisory-only", res_def["status"])
        self.assertEqual(0, len(st_default["batch_update_calls"]))
        sugg_file = mon_dir / "ethernet/issue-tracker/eth-cabling-asu-suggestions.json"
        self.assertTrue(sugg_file.is_file())
        self.assertEqual("SU1", json.loads(sugg_file.read_text(encoding="utf-8"))["candidates"][0]["suggested_a_su"])

        # 2) Opt-in `--backfill-eth-asu`: readback exception -> `readback-unverified`, `fault_map_exported == False`
        def _raise_on_readback(call_no: int, _s: dict[str, Any]) -> None:
            if call_no == 3:
                raise ConnectionError("readback network failure")

        st_unver: dict[str, Any] = {
            "rows": [list(eth_tpl["title"]), headers, _make_row("NV30101", "", "leaf1", "swp1", "gpu01", "New")],
            "on_full_get": _raise_on_readback,
        }
        res_unver = self.sync_mod.sync_eth_cabling_a_su(
            project=proj,
            spreadsheet_id="1" + "B" * 43,
            cabling_sheet="ETH Cabling",
            service=_make_fake_service(st_unver),
            monitor_dir=mon_dir,
            allow_online_write=True,
        )
        self.assertEqual("readback-unverified", res_unver["status"])
        self.assertFalse(res_unver["fault_map_exported"])
        self.assertEqual(1, len(st_unver["batch_update_calls"]), "must NOT blind-write rollback on readback error")

        # 3) Opt-in `--backfill-eth-asu`: readback mismatch + merged conflicts -> `readback-mismatch`,
        #    `fault_map_exported == False`, and NEVER blind-writes old value back!
        def _tamper_after_write(s: dict[str, Any]) -> None:
            s["rows"][2][idx_map["A-SU"]] = "MANUAL_OVERRIDE"
            s["rows"].append(_make_row("NV30999", "", "leaf1", "swp9", "gpu01", "New"))
            s["rows"].append(_make_row("NV30999", "", "leaf2", "swp9", "gpu02", "New"))

        st_mismatch: dict[str, Any] = {
            "rows": [
                list(eth_tpl["title"]),
                headers,
                _make_row("NV30101", "", "leaf1", "swp1", "gpu01", "New"),
                _make_row("NV30888", "", "leaf1", "swp2", "gpu01", "New"),
                _make_row("NV30888", "", "leaf2", "swp2", "gpu02", "New"),
            ],
            "after_batch_update": _tamper_after_write,
        }
        res_mm = self.sync_mod.sync_eth_cabling_a_su(
            project=proj,
            spreadsheet_id="1" + "C" * 43,
            cabling_sheet="ETH Cabling",
            service=_make_fake_service(st_mismatch),
            monitor_dir=mon_dir,
            allow_online_write=True,
        )
        self.assertEqual("readback-mismatch", res_mm["status"])
        self.assertFalse(res_mm["fault_map_exported"])
        # Merged initial conflict NV30888 + post-write conflict NV30999 = 2 conflicts!
        self.assertEqual(2, res_mm["conflicts"])
        self.assertEqual(1, len(st_mismatch["batch_update_calls"]), "must NEVER overwrite MANUAL_OVERRIDE back!")
        self.assertEqual("MANUAL_OVERRIDE", st_mismatch["rows"][2][idx_map["A-SU"]])


class V3125TopologyRefreshParallelAndGuardsTests(unittest.TestCase):
    """Contract 4 (`R25-34`, `R25-36`, Codex R26 §四): `topology_refresh.py` alias gates, cache/echo, parallel & partial block."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.topo_mod = _load_script_module("v3125_topology_refresh", ROOT / "tools/topology_refresh.py")

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir=_owned_tmp_base(), prefix="v3125-toporef-")
        self.addCleanup(self._tmp.cleanup)
        self.workdir = Path(self._tmp.name).resolve()

    def _create_mini_project(self) -> tuple[Path, Path]:
        repo = self.workdir / "http"
        proj = repo / "DAY0-Prepare/site-par"
        for sub in (
            "p2p",
            "p2p-rules",
            "99-output-p2p",
            "99-output-ztp",
            "99-output-monitor/ethernet/eth-info",
            "99-output-monitor/ethernet/eth-status",
            "99-output-monitor/infiniband/ufm-ibdiagnet",
            "99-output-monitor/infiniband/ib-status",
            "99-output-monitor/nvlink/nvsw-info",
            "99-output-monitor/nvlink/nvl-status",
        ):
            (proj / sub).mkdir(parents=True, exist_ok=True)
        for pkg_rel in ("tools", "ztp/tools", "monitor/tools"):
            (repo / pkg_rel).mkdir(parents=True, exist_ok=True)
            for src in (ROOT / pkg_rel).glob("*.py"):
                shutil.copy2(src, repo / pkg_rel / src.name)
        for seed in (ROOT / "DAY0-Prepare/template/p2p-rules").iterdir():
            if seed.is_file():
                shutil.copy2(seed, proj / "p2p-rules" / seed.name)

        (proj / "01-global.yaml").write_text("schema_version: 2\n", encoding="utf-8")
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
            "\n".join([
                ",".join(v2_hdr),
                ",".join(["leaf01", "eth", "tan-leaf", "192.0.2.11", "24", "192.0.2.1", "02:00:00:10:00:11", *mid_na, "MT2600ETH001"]),
                ",".join(["ib-leaf01", "ib", "NA", "192.0.2.21", "24", "192.0.2.1", "02:00:00:10:00:21", *mid_na, "MT2600IB0001"]),
                ",".join(["nvl-sw01", "nvl", "NA", "192.0.2.31", "24", "192.0.2.1", "02:00:00:10:00:31", *mid_na, "MT2600NVL001"]),
            ]) + "\n",
            encoding="utf-8",
        )
        (proj / "p2p-rules/01-inventory.log").write_text(
            "[Eth-SW]\nleaf*\n[IB-SW]\nib-leaf*\n[Server]\ngpu*\n",
            encoding="utf-8",
        )
        (proj / "p2p-rules/02-port-mapping.log").write_text(
            "[Eth-SW]\n1to1#,swp#\n[Server]\neth0,eth0\n[IB-SW]\n1to1#,sw#p1\n",
            encoding="utf-8",
        )
        p2p_v1 = _write_xlsx_workbook(
            proj / "p2p/fabric-v1.0.xlsx",
            [
                ("BasicData", [("Device", "SU"), ("leaf01", "SU1"), ("ib-leaf01", "SU1")]),
            ],
        )
        (proj / "p2p.xlsx").symlink_to("p2p/fabric-v1.0.xlsx")
        _ = p2p_v1
        (repo / "DAY0-Prepare/activate-project").symlink_to(proj.name)
        return repo, proj

    def test_r25_34_multi_source_alias_conflict_gates_and_9col_guid_host_interfaces_precheck(self) -> None:
        from tools import project_loader

        repo, proj = self._create_mini_project()

        # 1) 9-column 04-host-interfaces.csv with `guid` passes precheck cleanly!
        (proj / "04-host-interfaces.csv").write_text(
            "source,hostname,sn,interface,mac,ip,bond_master,timestamp,guid\n"
            "bcm,gpu01,SN01,mlx5_0,02:00:00:00:01:01,,,2026-12-25T00:00:00Z,0x4813890300111111\n",
            encoding="utf-8",
        )
        ctx_ok = project_loader.load_project_context(cli_project=proj, http_root=repo, allow_missing_subnets=True)
        hi_info = self.topo_mod._validate_aliases_and_host_interfaces(ctx_ok)
        self.assertTrue(hi_info["has_guid_column"])
        self.assertEqual(9, hi_info["column_count"])

        # 2) Each new R25-34 fatal diagnostic code blocks with exact physical line number!
        bad_cases = [
            (
                "invalid_source",
                "Source,P2P Device Name,Alias,Generator Name\n"
                "BAD SOURCE!,leaf01,su1-leaf01,\n",
                2,
            ),
            (
                "duplicate_source_device",
                "Source,P2P Device Name,Alias,Generator Name\n"
                "bcm,leaf01,su1-leaf01-a,\n"
                "bcm,leaf01,su1-leaf01-b,\n",
                2,
            ),
            (
                "alias_claimed_by_multiple_devices",
                "Source,P2P Device Name,Alias,Generator Name\n"
                "manual,leaf01,shared-alias,\n"
                "bcm,ib-leaf01,shared-alias,\n",
                2,
            ),
        ]
        for expected_code, csv_body, expected_line in bad_cases:
            with self.subTest(code=expected_code):
                (proj / "04-device-aliases.csv").write_text(csv_body, encoding="utf-8")
                ctx_bad = project_loader.load_project_context(
                    cli_project=proj, http_root=repo, allow_missing_subnets=True
                )
                with self.assertRaises(self.topo_mod.TopologyRefreshError) as ctx_err:
                    self.topo_mod._validate_aliases_and_host_interfaces(ctx_bad)
                self.assertIn(f"第 {expected_line} 行", str(ctx_err.exception))
                self.assertIn(expected_code, str(ctx_err.exception))

    def test_parallel_3net_topology_only_unbound_p2p_echo_cache_reuse_and_partial_failure_block(self) -> None:
        repo, proj = self._create_mini_project()
        (proj / "04-device-aliases.csv").write_text(
            "Source,P2P Device Name,Alias,Generator Name\n"
            "manual,leaf01,su1-leaf01,gen-leaf01\n",
            encoding="utf-8",
        )
        (proj / "04-host-interfaces.csv").write_text(
            "source,hostname,sn,interface,mac,ip,bond_master,timestamp,guid\n"
            "bcm,gpu01,SN01,mlx5_0,02:00:00:00:01:01,,,2026-12-25T00:00:00Z,0x4813890300111111\n",
            encoding="utf-8",
        )

        # Create an unbound newer workbook `p2p/fabric-v2.0.xlsx` — `topology_refresh` MUST warn without relinking `p2p.xlsx`!
        _write_xlsx_workbook(proj / "p2p/fabric-v2.0.xlsx", [("BasicData", [("Device", "SU"), ("leaf01", "SU9")])])

        # Set up lightweight ETH / IB / NVL post-collect scripts + HTML generator recording parallel overlap & flags
        for rel_d in ("ethernet/monitor", "infiniband/monitor", "nvlink/monitor", "monitor"):
            (repo / rel_d).mkdir(parents=True, exist_ok=True)

        eth_arch = _write_tar_gz(proj / "99-output-monitor/ethernet/eth-info/20261225-0200-prod.tar.gz", {"collection.json": b"{}"})
        ib_arch = _write_tar_gz(proj / "99-output-monitor/infiniband/ufm-ibdiagnet/20261225-0200-prod-0123456789abcdef_ufm01_ibdiagnet2.tgz", {"ibdiagnet2/ibdiagnet2.net_dump": b""})
        nvl_arch = _write_tar_gz(proj / "99-output-monitor/nvlink/nvsw-info/20261225-0200-prod.tar.gz", {"collection.json": b"{}"})

        events_log = self.workdir / "parallel-events.jsonl"
        post_tpl = (
            "#!/usr/bin/env python3\n"
            "import json, os, sys, time\n"
            "from pathlib import Path\n"
            "DOM = {dom!r}\n"
            "ARCH = Path({arch!r})\n"
            "LOG = Path({log!r})\n"
            "def discover_newest_eth_archive(d, env): return ARCH, env\n"
            "def discover_newest_nvl_archive(d, env): return ARCH, env\n"
            "if __name__ == '__main__':\n"
            "    t0 = time.time()\n"
            "    time.sleep(0.25)\n"
            "    t1 = time.time()\n"
            "    with LOG.open('a', encoding='utf-8') as fh:\n"
            "        fh.write(json.dumps({{'dom': DOM, 'argv': sys.argv[1:], 't0': t0, 't1': t1}}) + '\\n')\n"
            "    fail_dom = os.environ.get('TEST_FAIL_DOMAIN', '')\n"
            "    if fail_dom == DOM:\n"
            "        sys.stderr.write(f'simulated {{DOM}} failure\\n')\n"
            "        sys.exit(2)\n"
            "    mutate_file = os.environ.get('TEST_MUTATE_HOST_CSV', '')\n"
            "    if mutate_file and DOM == 'ib':\n"
            "        Path(mutate_file).write_text(Path(mutate_file).read_text(encoding='utf-8') + '# mid-flight edit\\n', encoding='utf-8')\n"
            "    st_idx = sys.argv.index('--status-dir') + 1\n"
            "    st = Path(sys.argv[st_idx]); st.mkdir(parents=True, exist_ok=True)\n"
            "    (st / 'latest-b.json').write_text(json.dumps({{'dom': DOM}}) + '\\n', encoding='utf-8')\n"
            "    sys.exit(0)\n"
        )
        (repo / "ethernet/monitor/post-collect.py").write_text(
            post_tpl.format(dom="eth", arch=str(eth_arch), log=str(events_log)), encoding="utf-8"
        )
        (repo / "infiniband/monitor/post-collect.py").write_text(
            post_tpl.format(dom="ib", arch=str(ib_arch), log=str(events_log)), encoding="utf-8"
        )
        (repo / "nvlink/monitor/post-collect.py").write_text(
            post_tpl.format(dom="nvl", arch=str(nvl_arch), log=str(events_log)), encoding="utf-8"
        )
        html_calls = self.workdir / "html-calls.log"
        (repo / "monitor/generate-monitor-html.py").write_text(
            "#!/usr/bin/env python3\n"
            "from pathlib import Path\n"
            "OUTPUT = Path('monitor.html')\n"
            f"def main(scope='prod', convert_p2p=False):\n"
            f"    Path({str(html_calls)!r}).open('a', encoding='utf-8').write(scope + '\\n')\n"
            "    OUTPUT.parent.mkdir(parents=True, exist_ok=True)\n"
            "    OUTPUT.write_text('<html>ok</html>\\n', encoding='utf-8')\n"
            "if __name__ == '__main__':\n"
            "    main()\n",
            encoding="utf-8",
        )

        # 1) Round 1: 3 networks run in parallel with `--topology-only`, `p2p.xlsx` stays pinned to `fabric-v1.0.xlsx`!
        out_buf = io.StringIO()
        from contextlib import redirect_stdout, redirect_stderr
        err_buf = io.StringIO()
        with redirect_stdout(out_buf), redirect_stderr(err_buf):
            rc1 = self.topo_mod.run_topology_refresh(project=proj, scope="prod", as_json=True, http_root=repo)
        self.assertEqual(0, rc1, err_buf.getvalue() + out_buf.getvalue())
        j1 = json.loads(out_buf.getvalue())
        self.assertTrue(j1["ok"])
        self.assertFalse(j1["p2p_conversion_reused"])
        self.assertEqual("fabric-v1.0.xlsx", j1["p2p_workbook"]["name"])
        self.assertIn("p2p/fabric-v2.0.xlsx", j1["p2p_workbook"]["newer_unbound_workbooks"])
        self.assertEqual("p2p/fabric-v1.0.xlsx", os.readlink(proj / "p2p.xlsx"), "must NOT silently relink explicit p2p.xlsx!")

        ev_rows = [json.loads(ln) for ln in events_log.read_text(encoding="utf-8").splitlines()]
        self.assertEqual({"eth", "ib", "nvl"}, {e["dom"] for e in ev_rows})
        for ev in ev_rows:
            self.assertIn("--topology-only", ev["argv"])
        # Prove true parallel execution: latest start t0 is strictly before earliest finish t1!
        max_start = max(e["t0"] for e in ev_rows)
        min_end = min(e["t1"] for e in ev_rows)
        self.assertLess(max_start, min_end, f"expected parallel overlap across 3 workers, got {ev_rows}")
        # Single unified HTML generation after parallel join!
        self.assertEqual(1, len(html_calls.read_text(encoding="utf-8").splitlines()))

        snap_path = proj / "99-output-p2p/active-topology-snapshot.json"
        snap1_bytes = snap_path.read_bytes()

        # 2) Round 2: Only `04-host-interfaces.csv` changes -> P2P conversion cache reused (`p2p_conversion_reused == True`)!
        (proj / "04-host-interfaces.csv").write_text(
            "source,hostname,sn,interface,mac,ip,bond_master,timestamp,guid\n"
            "bcm,gpu01,SN01,mlx5_0,02:00:00:00:01:01,,,2026-12-25T00:05:00Z,0x4813890300222222\n",
            encoding="utf-8",
        )
        out_buf2 = io.StringIO()
        with redirect_stdout(out_buf2), redirect_stderr(io.StringIO()):
            rc2 = self.topo_mod.run_topology_refresh(project=proj, scope="prod", as_json=True, http_root=repo)
        self.assertEqual(0, rc2)
        j2 = json.loads(out_buf2.getvalue())
        self.assertTrue(j2["p2p_conversion_reused"])
        snap2_bytes = snap_path.read_bytes()
        self.assertNotEqual(snap1_bytes, snap2_bytes)

        # 3) Round 3: Partial domain failure (`TEST_FAIL_DOMAIN=ib`) -> exit 1 `partial_refresh_failed`,
        #    HTML NOT regenerated, and `active-topology-snapshot.json` retains Round 2 generation byte-for-byte!
        html_count_before_fail = len(html_calls.read_text(encoding="utf-8").splitlines())
        out_buf3 = io.StringIO()
        old_fail = os.environ.get("TEST_FAIL_DOMAIN")
        os.environ["TEST_FAIL_DOMAIN"] = "ib"
        try:
            with redirect_stdout(out_buf3), redirect_stderr(io.StringIO()):
                rc3 = self.topo_mod.run_topology_refresh(project=proj, scope="prod", as_json=True, http_root=repo)
        finally:
            if old_fail is None:
                os.environ.pop("TEST_FAIL_DOMAIN", None)
            else:
                os.environ["TEST_FAIL_DOMAIN"] = old_fail

        self.assertEqual(1, rc3)
        j3 = json.loads(out_buf3.getvalue())
        self.assertFalse(j3["ok"])
        self.assertEqual("partial_refresh_failed", j3["status"])
        self.assertEqual(["ib"], j3["failed_domains"])
        self.assertEqual(sorted(["eth", "nvl"]), sorted(j3["succeeded_domains"]))
        self.assertEqual(snap2_bytes, snap_path.read_bytes(), "previous active-topology-snapshot.json must survive!")
        self.assertEqual(html_count_before_fail, len(html_calls.read_text(encoding="utf-8").splitlines()))

        # 4) Round 4: Mid-flight input mutation (`TEST_MUTATE_HOST_CSV`) -> exit 1 `partial_refresh_failed`,
        #    previous `active-topology-snapshot.json` preserved!
        out_buf4 = io.StringIO()
        os.environ["TEST_MUTATE_HOST_CSV"] = str(proj / "04-host-interfaces.csv")
        try:
            with redirect_stdout(out_buf4), redirect_stderr(io.StringIO()):
                rc4 = self.topo_mod.run_topology_refresh(project=proj, scope="prod", as_json=True, http_root=repo)
        finally:
            os.environ.pop("TEST_MUTATE_HOST_CSV", None)

        self.assertEqual(1, rc4)
        j4 = json.loads(out_buf4.getvalue())
        self.assertFalse(j4["ok"])
        self.assertEqual("partial_refresh_failed", j4["status"])
        self.assertEqual("inputs_mutated_during_refresh", j4["reason"])
        self.assertEqual(snap2_bytes, snap_path.read_bytes())


if __name__ == "__main__":
    unittest.main()
