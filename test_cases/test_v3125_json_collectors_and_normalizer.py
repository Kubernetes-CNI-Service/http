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

    def test_real_sw_info_sh_multisection_border_stripping_fact_cache_post_collect_and_projection_closed_loop(self) -> None:
        """Codex R27 §四.2: Real `sw-info.sh` `.info` -> `.tar.gz` -> `load_or_build_fact_cache` + `post-collect.py` -> 0 JSON failures -> `legacy_projection_adapter`."""
        sw_info_sh = ROOT / "ethernet/monitor/sw-info.sh"
        with tempfile.TemporaryDirectory(dir=_owned_tmp_base(), prefix="v3125-swinfo-e2e-") as tmp:
            base = Path(tmp).resolve()
            stub_bin = base / "stub-bin"
            tmp_run = base / "tmp-run"
            bond_dir = base / "bonding"
            work_sw = base / "work-sw"
            for d in (stub_bin, tmp_run, bond_dir, work_sw):
                d.mkdir(parents=True, exist_ok=True)

            def _write_stub(path: Path, body: str) -> None:
                path.write_text(body, encoding="utf-8")
                path.chmod(0o755)

            if_json = json.dumps({
                "swp1": {
                    "type": "swp",
                    "link": {
                        "admin-status": "up",
                        "oper-status": "up",
                        "speed": "400G",
                        "mtu": 9216,
                        "carrier-transitions": 1,
                        "oper-status-last-change": "2026-12-27 01:00:00",
                        "phy": {"effective-ber": "1e-16", "effective-errors": 0},
                        "stats": {"ecn-marked-packets": 3, "pfc-rx": 0, "pfc-tx": 2},
                    },
                },
                "swp2": {
                    "type": "swp",
                    "link": {"admin-status": "up", "oper-status": "down", "speed": "400G", "mtu": 9216},
                },
                "swp3": {
                    "type": "swp",
                    "link": {"admin-status": "up", "oper-status": "up", "speed": "100G", "mtu": 9216},
                },
            })
            cfg_json = json.dumps([
                {
                    "set": {
                        "vrf": {
                            "TENANT_A": {
                                "router": {
                                    "bgp": {
                                        "address-family": {
                                            "ipv4-unicast": {
                                                "route-export": {"to-evpn": {"route-target": {"65000:3": {}}}}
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
            ])
            xcvr_text = (
                "swp2:\n"
                "  vendor: NVIDIA\n"
                "  part-number: MMA4Z00-NS400\n"
                "  serial-number: MT2612X00999\n"
                "  status: Inserted\n"
                "  temperature: 61.5 C\n"
                "  high-alarm-threshold: 75.0 C\n"
                "  channel-1:\n"
                "    rx-power:\n"
                "      power: 0.00 mW / -inf dBm\n"
                "      rx-los: true\n"
                "      low-alarm-threshold: 0.10 mW / -10.0 dBm\n"
                "    tx-power:\n"
                "      power: 1.25 mW / 0.97 dBm\n"
            )
            lldp_json = json.dumps({
                "lldp": {
                    "interface": [
                        {
                            "swp1": {
                                "chassis": {"gpu-sharon-01": {"id": {"type": "mac", "value": "02:11:22:33:44:11"}, "descr": "Ubuntu"}},
                                "port": {"id": {"type": "ifname", "value": "eth0"}},
                                "rid": "1",
                            }
                        }
                    ]
                }
            })
            fdb_json = json.dumps([
                {"ifname": "swp1", "mac": "02:aa:bb:cc:dd:11", "vlan": 100, "state": "reachable"},
                {"ifname": "bond1", "mac": "02:aa:bb:cc:dd:33", "vlan": 200, "state": "reachable"},
                {"ifname": "swp1", "mac": "01:00:5e:00:00:01", "vlan": 100, "state": "reachable"},
                {"ifname": "vxlan48", "mac": "02:aa:bb:cc:dd:88", "dst": "10.0.0.9"},
            ])
            ip_link_json = json.dumps([
                {"ifname": "swp3", "master": "bond1", "operstate": "UP"},
            ])

            payloads_dir = base / "payloads"
            payloads_dir.mkdir()
            (payloads_dir / "if.json").write_text(if_json + "\n", encoding="utf-8")
            (payloads_dir / "cfg.json").write_text(cfg_json + "\n", encoding="utf-8")
            (payloads_dir / "xcvr.txt").write_text(xcvr_text, encoding="utf-8")
            (payloads_dir / "lldp.json").write_text(lldp_json + "\n", encoding="utf-8")
            (payloads_dir / "fdb.json").write_text(fdb_json + "\n", encoding="utf-8")
            (payloads_dir / "ip_link.json").write_text(ip_link_json + "\n", encoding="utf-8")

            _write_stub(stub_bin / "hostname", "#!/bin/sh\necho eth-sharon-leaf01\n")
            _write_stub(
                stub_bin / "nv",
                "#!/bin/sh\n"
                'case "$*" in\n'
                '  "show platform") printf "system-type  SN5600\\nserial-number  MT2600SHARON01\\n" ;;\n'
                '  "show platform -o json") printf "{\\"system-type\\":\\"SN5600\\",\\"product-name\\":\\"SN5600\\",\\"software-version\\":\\"5.11.0\\"}\\n" ;;\n'
                '  "show system version -o json") printf "{\\"os-version\\":\\"5.11.0\\",\\"uptime\\":7200}\\n" ;;\n'
                f'  "show interface -o json") cat "{payloads_dir / "if.json"}" ;;\n'
                f'  "config show") cat "{payloads_dir / "cfg.json"}" ;;\n'
                f'  "show platform transceiver detail") cat "{payloads_dir / "xcvr.txt"}" ;;\n'
                '  "show lldp -o json") printf "{\\"interface\\":{}}\\n" ;;\n'
                '  "show bridge domain br_default mac-table -o json") printf "{}\\n" ;;\n'
                '  *"-o json") printf "{\\"ok\\":true}\\n" ;;\n'
                '  *) printf "Interface       Admin Status  Oper Status   Speed  MTU   Type  Remote Host      Remote Port  Summary\\n--------------  ------------  ------------  -----  ----  ----  ---------------  -----------  -------\\nswp1            up            up            400G   9216  swp   gpu-sharon-01    eth0         \\n" ;;\n'
                'esac\n',
            )
            _write_stub(
                stub_bin / "ip",
                "#!/bin/sh\n"
                'case "$*" in\n'
                f'  "-j -d link show") cat "{payloads_dir / "ip_link.json"}" ;;\n'
                '  "-o link show type vrf") printf "4: TENANT_A: <UP>\\n" ;;\n'
                '  "vrf list") printf "Name      Table\\n--------  -----\\nTENANT_A  1001\\n" ;;\n'
                '  *"-j"*) printf "[]\\n" ;;\n'
                '  *) printf "eth0             UP             02:00:00:10:00:11 <BROADCAST,MULTICAST,UP,LOWER_UP>\\n" ;;\n'
                'esac\n',
            )
            _write_stub(
                stub_bin / "bridge",
                "#!/bin/sh\n"
                'case "$*" in\n'
                f'  "-j fdb show") cat "{payloads_dir / "fdb.json"}" ;;\n'
                '  *) printf "02:aa:bb:cc:dd:11 dev swp1 vlan 100 master br_default\\n" ;;\n'
                'esac\n',
            )
            _write_stub(stub_bin / "lldpcli", f'#!/bin/sh\ncat "{payloads_dir / "lldp.json"}"\n')
            for simple_cmd in ("clagctl", "timedatectl", "df", "free", "top", "uptime"):
                _write_stub(stub_bin / simple_cmd, "#!/bin/sh\necho 'up 2 hours'\n")

            run_res = subprocess.run(
                ["/bin/bash", str(sw_info_sh), "--category", "all", "--json-fast"],
                cwd=work_sw,
                env={
                    "PATH": f"{stub_bin}:/usr/bin:/bin",
                    "TMPDIR": str(tmp_run),
                    "PROC_NET_BONDING_DIR": str(bond_dir),
                },
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(0, run_res.returncode, run_res.stderr)
            info_file = work_sw / "monitor/eth-sharon-leaf01.info"
            self.assertTrue(info_file.is_file())
            raw_info_bytes = info_file.read_bytes()
            self.assertIn(b"####################################################\n# Execute Command: bridge -j fdb show\n####################################################", raw_info_bytes)

            proj = base / "proj"
            eth_arch = _write_tar_gz(
                proj / "99-output-monitor/ethernet/eth-info/20261227-0100-prod.tar.gz",
                {
                    "collection.json": json.dumps({
                        "environment": "prod",
                        "collected_at": "2026-12-27T01:00:00Z",
                        "device_count": 1,
                        "planned_devices": ["eth-sharon-leaf01"],
                    }).encode("utf-8"),
                    "eth-sharon-leaf01.info": raw_info_bytes,
                },
            )

            # 1st load_or_build_fact_cache builds 0600 cache; 2nd call hits cache!
            built = nvue_json_normalizer.load_or_build_fact_cache(proj, "prod", eth_arch)
            self.assertFalse(built.cache_hit)
            self.assertTrue(built.cache_path.is_file())
            self.assertEqual(0o600, stat.S_IMODE(built.cache_path.stat().st_mode))

            hit = nvue_json_normalizer.load_or_build_fact_cache(proj, "prod", eth_arch)
            self.assertTrue(hit.cache_hit)

            snap = hit.devices["eth-sharon-leaf01"]
            # ZERO false-positive JSON failures across all 11+ JSON sections and `bridge -j fdb show`!
            self.assertEqual([], snap.collection_quality["failed_commands"])
            self.assertIn("swp1", snap.interfaces)
            self.assertIn("swp2", snap.interfaces)
            self.assertEqual("400G", snap.interfaces["swp1"]["speed"])
            self.assertEqual("gpu-sharon-01", snap.interfaces["swp1"]["lldp_neighbors"][0]["remote_host"])
            # Optical transceiver DOM extracted from `nv show platform transceiver detail`
            self.assertTrue(snap.interfaces["swp2"]["transceiver"]["present"])
            self.assertEqual(61.5, snap.interfaces["swp2"]["transceiver"]["temperature_c"])
            self.assertTrue(snap.interfaces["swp2"]["transceiver"]["native_flags"]["alarm"])
            # Config & SharonAI-style `bridge -j fdb show` extracted cleanly
            self.assertEqual({"TENANT_A": ["65000:3"]}, snap.config_projection_safe["vrf_route_targets_str_keys"])
            self.assertEqual({"swp1": "off", "swp2": "off"}, snap.config_projection_safe["port_fec_mode"])
            self.assertEqual(
                [
                    {"port": "swp1", "mac": "02:aa:bb:cc:dd:11", "vlan": 100, "source": "bridge_fdb_json"},
                    {"port": "swp3", "mac": "02:aa:bb:cc:dd:33", "vlan": 200, "source": "bridge_fdb_json"},
                ],
                snap.bridge_fdb,
            )

            # Layer-3 `legacy_projection_adapter` closed loop + rendered `.info` round-trip!
            lldp_obs = legacy_projection_adapter.project_to_lldp_observations(snap)
            self.assertEqual(1, len(lldp_obs))
            self.assertEqual("gpu-sharon-01", lldp_obs[0]["remote_host"])
            fb_map = legacy_projection_adapter.project_to_feedback_config_map(snap)
            self.assertEqual("off", fb_map["interface"]["swp1"]["link"]["fec"])
            link_rows = legacy_projection_adapter.project_to_legacy_link_csv_rows(snap)
            self.assertTrue(any(r["Interface"] == "swp1" and r["Peer"] == "gpu-sharon-01" for r in link_rows))
            rendered_info = legacy_projection_adapter.project_to_legacy_info_sections(snap).render_info_text()
            roundtrip_snap = nvue_json_normalizer.normalize_switch_facts(rendered_info, canonical_id="eth-sharon-leaf01")
            self.assertEqual([], roundtrip_snap.collection_quality["failed_commands"])

            # Verify `{ethernet,infiniband,nvlink}/monitor/post-collect.py` fact-cache wiring (including pure legacy text `.info` without JSON!)
            eth_post_mod = _load_script_module("v3125_eth_post_fc", ROOT / "ethernet/monitor/post-collect.py")
            ib_post_mod = _load_script_module("v3125_ib_post_fc", ROOT / "infiniband/monitor/post-collect.py")
            nvl_post_mod = _load_script_module("v3125_nvl_post_fc", ROOT / "nvlink/monitor/post-collect.py")

            proj2 = base / "proj-legacy-and-3net"
            pure_legacy_info = (
                "====================================================\n"
                "Device:       legacy-sw01\n"
                "Switch Type:  NVLINK (MNV3100)\n"
                "Collect Time: 2026-12-27 01:05:00\n"
                "====================================================\n\n"
                "####################################################\n"
                "# Execute Command: nv show platform\n"
                "####################################################\n"
                "system-type  MNV3100\n\n"
                "====================================================\n"
                "# Collect complete\n"
                "====================================================\n"
            ).encode("utf-8")
            e_arch = _write_tar_gz(proj2 / "99-output-monitor/ethernet/eth-info/20261227-0105-prod.tar.gz", {"eth-sharon-leaf01.info": raw_info_bytes})
            i_arch = _write_tar_gz(proj2 / "99-output-monitor/infiniband/ib-info/20261227-0105.tar.gz", {"ib-leaf01.info": pure_legacy_info})
            n_arch = _write_tar_gz(proj2 / "99-output-monitor/nvlink/nvsw-info/20261227-0105-prod.tar.gz", {"legacy-sw01.info": pure_legacy_info})

            eth_post_mod._maybe_warm_eth_fact_cache(proj2, "prod", e_arch)
            ib_post_mod._maybe_warm_ib_fact_cache(proj2, "prod", None)
            nvl_post_mod._maybe_warm_nvl_fact_cache(proj2, "prod", n_arch)

            for check_arch in (e_arch, i_arch, n_arch):
                cached = nvue_json_normalizer.load_or_build_fact_cache(proj2, "prod", check_arch)
                self.assertTrue(cached.cache_hit, f"expected post-collect fact-cache hit for {check_arch.name}")

    def test_r29_05_system_version_product_release_all_formats_conflicts_cache_upgrade_and_lossless_projection(self) -> None:
        """Codex R29-05: 3-fabric `product-release -> os_version`, JSON operational shapes, conflicts, cache upgrade & projection parity."""
        eth_info = (
            "====================================================\n"
            "Device:       eth-spx-leaf004\n"
            "Switch Type:  ETH (SN5610)\n"
            "Collect Time: 2026-12-22 20:19:54\n"
            "====================================================\n\n"
            "####################################################\n"
            "# Execute Command: nv show platform\n"
            "####################################################\n"
            "               operational                                       \n"
            "-------------  --------------------------------------------------\n"
            "part-number    920-9N42F-00RI-3C1                                \n"
            "serial-number  MT2634600ETH                                      \n"
            "asic-model     Spectrum-4                                        \n"
            "system-type    SN5610                                            \n\n"
            "####################################################\n"
            "# Execute Command: nv show system version\n"
            "####################################################\n"
            "                 operational                 \n"
            "---------------  ----------------------------\n"
            "onie             2025.05-5.3.0017-115200     \n"
            "kernel           6.1.0-cl-1-amd64            \n"
            "base-os          Debian GNU/Linux 12.15      \n"
            "product-release  5.18.1                      \n"
            "image                                        \n"
            "  build-id       5.18.1.0013                 \n\n"
            "####################################################\n"
            "# Execute Command: nv show platform transceiver detail\n"
            "####################################################\n"
            "swp1:\n"
            "  cable-type                : Optical module\n"
            "  status                    : Inserted\n"
            "  vendor-name               : NVIDIA\n"
            "  vendor-pn                 : MMS4X00-NM-T\n"
            "  vendor-sn                 : MT2633DM0001\n"
            "  temperature:\n"
            "    temperature             : 43.50 C\n"
            "    high-alarm-threshold    : 80.00 C\n"
            "    low-alarm-threshold     : -10.00 C\n"
            "    high-warning-threshold  : 70.00 C\n"
            "    low-warning-threshold   : 0.00 C\n"
            "  voltage:\n"
            "    voltage                 : 3.30 V\n"
            "    high-alarm-threshold    : 3.50 V\n"
            "    low-alarm-threshold     : 3.10 V\n"
            "  channel:\n"
            "    channel-1:\n"
            "      rx-power:\n"
            "        power                 : 0.00 mW / -inf dBm\n"
            "        high-alarm-threshold  : 7.00 dBm\n"
            "        low-alarm-threshold   : -9.90 dBm\n"
            "        high-warning-threshold: 4.50 dBm\n"
            "        low-warning-threshold : -5.90 dBm\n"
            "      tx-power:\n"
            "        power                 : 1.30 mW / 1.14 dBm\n"
            "        high-alarm-threshold  : 7.00 dBm\n"
            "        low-alarm-threshold   : -6.90 dBm\n"
            "      tx-bias-current:\n"
            "        current               : 318.0 mA\n"
            "        high-alarm-threshold  : 500.0 mA\n"
            "        low-alarm-threshold   : 100.0 mA\n"
            "    rx-los        : True\n\n"
            "####################################################\n"
            "# Execute Command: nv show interface\n"
            "####################################################\n"
            "Interface       Admin Status  Oper Status  Speed  MTU   Type  Remote Host      Remote Port  Summary\n"
            "--------------  ------------  -----------  -----  ----  ----  ---------------  -----------  -------\n"
            "swp1s0          up            down         400G   9216  swp   gpu-synth-01     eth0         \n\n"
            "####################################################\n"
            "# Execute Command: lldpcli -f json show neighbors details\n"
            "####################################################\n"
            + json.dumps({
                "lldp": {
                    "interface": [
                        {"swp1s0": {"chassis": {"gpu-synth-01": {"id": {"type": "mac", "value": "02:11:22:33:44:55"}, "descr": "Ubuntu", "mgmt-ip": ["192.0.2.55"]}}, "port": {"id": {"type": "ifname", "value": "eth0"}}, "rid": "1"}},
                        {"swp1s0": {"chassis": {"dpu-synth-01": {"id": {"type": "mac", "value": "02:11:22:33:44:56"}, "descr": "BF3"}}, "port": {"id": {"type": "ifname", "value": "oob0"}}, "rid": "2"}},
                    ]
                }
            })
            + "\n\n"
            "####################################################\n"
            "# Execute Command: nv config show\n"
            "####################################################\n"
            "nv set interface swp1s0 link fec off\n"
            "nv set vrf VRF_PROD router bgp address-family ipv4-unicast route-export to-evpn route-target 65000:9\n\n"
            "####################################################\n"
            "# Execute Command: bridge -j fdb show\n"
            "####################################################\n"
            '[{"ifname":"swp1s0","mac":"02:aa:bb:cc:00:11","vlan":101,"state":"reachable"}]\n\n'
            "====================================================\n"
            "# Collect complete\n"
            "====================================================\n"
        )

        ib_info = (
            "====================================================\n"
            "Device:       ib-spine003.fabric.example\n"
            "Switch Type:  IB (Q3400_RA)\n"
            "Collect Time: 2026-12-22 09:26:36\n"
            "====================================================\n\n"
            "####################################################\n"
            "# Execute Command: nv show platform\n"
            "####################################################\n"
            "               operational                                       \n"
            "-------------  --------------------------------------------------\n"
            "part-number    920-9B36F-00RX-8S0                                \n"
            "serial-number  MT2626J03IB1                                      \n"
            "system-type    Q3400_RA                                          \n\n"
            "####################################################\n"
            "# Execute Command: nv show system version\n"
            "####################################################\n"
            "                 operational                        \n"
            "---------------  -----------------------------------\n"
            "base-os          NVOS Debian GNU/Linux 12 (bookworm)\n"
            "product-release  25.03.1015                         \n"
            "image                                               \n"
            "  build-id       nvos-25.03.1015                    \n\n"
            "####################################################\n"
            "# Execute Command: nv show platform transceiver detail\n"
            "####################################################\n"
            "sw1:\n"
            "  status                 : Inserted\n"
            "  vendor-name            : NVIDIA\n"
            "  vendor-pn              : MMS4X00-NM-T\n"
            "  vendor-sn              : MT2632DM00IB\n"
            "  temperature:\n"
            "    temperature          : 29.00 C\n"
            "    high-alarm-threshold : 80.00 C\n"
            "  channel:\n"
            "    channel-1:\n"
            "      rx-power:\n"
            "        power            : 0.00 mW / -inf dBm\n"
            "        high-alarm-thresh: 7.00 dBm\n"
            "        low-alarm-thresh : -9.91 dBm\n"
            "      tx-power:\n"
            "        power            : 1.00 mW / 0.00 dBm\n"
            "        high-alarm-thresh: 7.00 dBm\n"
            "        low-alarm-thresh : -6.90 dBm\n"
            "      tx-bias-current:\n"
            "        high-alarm-thresh: 500.00 mA\n"
            "        low-alarm-thresh : 100.00 mA\n"
            "      rx-los        : True\n\n"
            "####################################################\n"
            "# Execute Command: nv show interface\n"
            "####################################################\n"
            "Interface       Admin Status  Oper Status  Speed  MTU   Type  Remote Host  Remote Port  Summary\n"
            "--------------  ------------  -----------  -----  ----  ----  -----------  -----------  -------\n"
            "sw1p1           up            down         800G   4096  ib    -            -            \n\n"
            "====================================================\n"
            "# Collect complete\n"
            "====================================================\n"
        )

        nvl_info = (
            "====================================================\n"
            "Device:       nvlsw-r09-sw09\n"
            "Switch Type:  NVLINK (N5500_LD)\n"
            "Collect Time: 2026-12-22 09:46:17\n"
            "====================================================\n\n"
            "####################################################\n"
            "# Execute Command: nv show platform\n"
            "####################################################\n"
            "               operational                             \n"
            "-------------  ----------------------------------------\n"
            "part-number    920-9K33R-00MV-GS0                      \n"
            "serial-number  MT2619602NVL                            \n"
            "system-type    N5500_LD                                \n\n"
            "####################################################\n"
            "# Execute Command: nv show system version\n"
            "####################################################\n"
            "                 operational                        \n"
            "---------------  -----------------------------------\n"
            "base-os          NVOS Debian GNU/Linux 12 (bookworm)\n"
            "product-release  25.02.4354                         \n"
            "image                                               \n"
            "  build-id       nvos-25.02.4354                    \n\n"
            "####################################################\n"
            "# Execute Command: nv show platform transceiver detail\n"
            "####################################################\n\n"
            "####################################################\n"
            "# Execute Command: nv show interface\n"
            "####################################################\n"
            "Interface       Admin Status  Oper Status  Speed  MTU   Type  Remote Host  Remote Port  Summary\n"
            "--------------  ------------  -----------  -----  ----  ----  -----------  -----------  -------\n"
            "acp1            up            up           800G   9216  nvl   -            -            \n\n"
            "====================================================\n"
            "# Collect complete\n"
            "====================================================\n"
        )

        # 1) Verify ETH / IB / NVLink `.info` normalization + lossless Layer-3 projection round-trip:
        s_eth = nvue_json_normalizer.normalize_switch_facts(eth_info)
        self.assertEqual("5.18.1", s_eth.device["os_version"])
        self.assertEqual("nv show system version:product-release", s_eth.device["os_version_source"])
        self.assertEqual("SN5610", s_eth.device["platform"])
        self.assertEqual("920-9N42F-00RI-3C1", s_eth.device["model"])
        self.assertEqual("MT2634600ETH", s_eth.device["serial_number"])
        self.assertEqual("cumulus", s_eth.device["os_family"])
        x_eth = s_eth.interfaces["swp1s0"]["transceiver"]
        self.assertEqual("MMS4X00-NM-T", x_eth["part_number"])
        self.assertEqual("MT2633DM0001", x_eth["serial_number"])
        self.assertEqual(80.0, x_eth["temperature_thresholds_c"]["high_alarm"])
        self.assertEqual(70.0, x_eth["temperature_thresholds_c"]["high_warn"])
        self.assertTrue(x_eth["native_flags"]["alarm"])
        tx_ch = next(c for c in x_eth["channels"] if c["direction"] == "tx")
        self.assertEqual(7.0, tx_ch["thresholds_dbm"]["high_alarm"])
        self.assertEqual(-6.9, tx_ch["thresholds_dbm"]["low_alarm"])

        rt_eth = nvue_json_normalizer.normalize_switch_facts(
            legacy_projection_adapter.project_to_legacy_info_sections(s_eth).render_info_text(),
            canonical_id=s_eth.device["canonical_id"],
        )
        self.assertEqual("5.18.1", rt_eth.device["os_version"])
        self.assertEqual("920-9N42F-00RI-3C1", rt_eth.device["model"])
        self.assertEqual("MT2634600ETH", rt_eth.device["serial_number"])
        self.assertEqual(s_eth.bridge_fdb, rt_eth.bridge_fdb)
        self.assertEqual(s_eth.config_projection_safe["vrf_route_targets_str_keys"], rt_eth.config_projection_safe["vrf_route_targets_str_keys"])
        self.assertEqual(s_eth.config_projection_safe["port_fec_mode"], rt_eth.config_projection_safe["port_fec_mode"])
        self.assertEqual(2, len(rt_eth.interfaces["swp1s0"]["lldp_neighbors"]))
        self.assertTrue(rt_eth.interfaces["swp1s0"]["transceiver"]["native_flags"]["alarm"])
        self.assertEqual("MMS4X00-NM-T", rt_eth.interfaces["swp1s0"]["transceiver"]["part_number"])

        s_ib = nvue_json_normalizer.normalize_switch_facts(ib_info)
        self.assertEqual("25.03.1015", s_ib.device["os_version"])
        self.assertEqual("Q3400_RA", s_ib.device["platform"])
        self.assertEqual("nvos", s_ib.device["os_family"])
        self.assertTrue(s_ib.interfaces["sw1p1"]["transceiver"]["native_flags"]["alarm"])
        self.assertIn("rx_los", s_ib.interfaces["sw1p1"]["transceiver"]["native_flags"]["raw_reason"])

        s_nvl = nvue_json_normalizer.normalize_switch_facts(nvl_info)
        self.assertEqual("25.02.4354", s_nvl.device["os_version"])
        self.assertEqual("N5500_LD", s_nvl.device["platform"])
        self.assertIn("nv show platform transceiver detail", s_nvl.collection_quality["missing_commands"])
        self.assertFalse(s_nvl.interfaces["acp1"]["transceiver"]["present"])
        self.assertEqual([], s_nvl.interfaces["acp1"]["transceiver"]["channels"])

        # 2) Verify all `nv show system version -o json` shapes + conflict warning + missing reason:
        for json_payload in (
            {"product-release": "5.18.1"},
            {"product-release": {"operational": "5.18.1"}},
            {"operational": {"product-release": "5.18.1"}},
            {"version-id": "5.18.1"},
        ):
            sj = nvue_json_normalizer.normalize_switch_facts(
                {"nv show system version -o json": json.dumps(json_payload)},
                canonical_id="json-ver-sw",
            )
            self.assertEqual("5.18.1", sj.device["os_version"], f"failed for {json_payload}")
            self.assertEqual([], sj.collection_quality["warnings"])

        s_conf = nvue_json_normalizer.normalize_switch_facts(
            {
                "nv show system version -o json": '{"product-release": "5.18.1"}',
                "nv show platform -o json": '{"system-type": "SN5610", "software-version": "5.11.0"}',
            },
            canonical_id="conflict-sw",
        )
        self.assertEqual("5.18.1", s_conf.device["os_version"])
        self.assertEqual("nv show system version -o json:product-release", s_conf.device["os_version_source"])
        self.assertTrue(any("os_version_conflict" in w for w in s_conf.collection_quality["warnings"]))
        self.assertEqual(2, len(s_conf.collection_quality["version_conflicts"]))

        s_miss = nvue_json_normalizer.normalize_switch_facts({"nv show platform": "system-type  SN5610\n"}, canonical_id="no-ver-sw")
        self.assertEqual("", s_miss.device["os_version"])
        self.assertEqual("missing_system_version_command", s_miss.collection_quality["missing_fields"]["os_version"])

        # 3) Verify cache version upgrade (`v3.1.25-fact-3` -> `v3.1.26-fact-1`) triggers automatic offline rebuild:
        with tempfile.TemporaryDirectory(dir=_owned_tmp_base(), prefix="v3126-fver-upg-") as tmp:
            proj = Path(tmp) / "proj"
            arch = _write_tar_gz(proj / "20261227-0200-prod.tar.gz", {"eth-spx-leaf004.info": eth_info.encode("utf-8")})
            asha = hashlib.sha256(arch.read_bytes()).hexdigest()
            stale_v3 = nvue_json_normalizer.fact_cache_path(proj, "prod", asha, normalizer_version="v3.1.25-fact-3")
            stale_v3.parent.mkdir(parents=True, exist_ok=True)
            stale_v3.write_text(
                json.dumps({
                    "schema_version": 1,
                    "normalizer_version": "v3.1.25-fact-3",
                    "scope": "prod",
                    "archive_sha256": asha,
                    "devices": {"eth-spx-leaf004": {"schema_version": 1, "normalizer_version": "v3.1.25-fact-3", "device": {"canonical_id": "eth-spx-leaf004", "os_version": ""}, "collection_quality": {}, "config_projection_safe": {}, "bridge_fdb": [], "interfaces": {}}},
                }) + "\n",
                encoding="utf-8",
            )
            os.chmod(stale_v3, 0o600)

            rebuilt = nvue_json_normalizer.load_or_build_fact_cache(proj, "prod", arch)
            self.assertFalse(rebuilt.cache_hit, "stale v3.1.25-fact-3 cache must NOT hit after normalizer version upgrade!")
            self.assertEqual("v3.1.26-fact-1", rebuilt.normalizer_version)
            self.assertEqual("5.18.1", rebuilt.devices["eth-spx-leaf004"].device["os_version"])
            hit_v26 = nvue_json_normalizer.load_or_build_fact_cache(proj, "prod", arch)
            self.assertTrue(hit_v26.cache_hit)

    def test_r26_11_transceiver_pn_and_fw_unified_priority_breakout_and_cmis_exclusion(self) -> None:
        self.assertEqual("v3.1.26-fact-1", nvue_json_normalizer.NORMALIZER_VERSION)

        cli_info = (
            "====================================================\n"
            "Device:       spx-xcvr-sw01\n"
            "Switch Type:  ETH (SN5610)\n"
            "Collect Time: 2026-12-28 01:00:00\n"
            "====================================================\n\n"
            "####################################################\n"
            "# Execute Command: nv show platform transceiver detail\n"
            "####################################################\n"
            "swp1:\n"
            "  status              : Inserted\n"
            "  vendor-pn           : MMS4X00-NM-T\n"
            "  part-number         : LEGACY-PN-IGNORED\n"
            "  vendor-rev          : A2\n"
            "  revision-compliance : Rev. 5.1\n"
            "swp2:\n"
            "  status              : Inserted\n"
            "  vendor-pn           : N/A\n"
            "  part-number         : 980-9IAH1-00XM00\n"
            "  vendor-rev          : A2\n"
            "  fw-version          : 46.150.55\n"
            "  revision-compliance : Rev. 5.1\n"
            "swp3:\n"
            "  status              : Inserted\n"
            "  vendor-pn           : na\n"
            "  part-number         : -\n"
            "  fw-version          : NONE\n"
            "  active-firmware     : 70.10.11016\n"
            "swp4:\n"
            "  status              : Inserted\n"
            "  vendor-pn           : MMA4Z00-NS400\n"
            "  fw-version          : -\n"
            "  active-firmware     : N/A\n"
            "  firmware-version    : 130.13.0\n"
            "swp5:\n"
            "  status              : Inserted\n"
            "  revision-compliance : Rev. 5.1\n"
            "swp6:\n"
            "  status              : Absent\n"
            "  vendor-pn           : STALE-PN\n"
            "  fw-version          : 99.99.99\n"
            "fnm1:\n"
            "  status              : Inserted\n"
            "  vendor-pn           : MMS4X00-NM-T\n"
            "  vendor-rev          : A2\n"
            "  fw-version          : 2.129.0\n\n"
            "####################################################\n"
            "# Execute Command: nv show interface\n"
            "####################################################\n"
            "Interface  Admin Status  Oper Status  Speed  MTU   Type  Remote Host  Remote Port  Summary\n"
            "---------  ------------  -----------  -----  ----  ----  -----------  -----------  -------\n"
            "swp1s0     up            up           400G   9216  swp   -            -            \n"
            "swp1s1     up            up           400G   9216  swp   -            -            \n"
            "swp2s0     up            up           400G   9216  swp   -            -            \n"
            "swp3       up            up           400G   9216  swp   -            -            \n"
            "swp4       up            up           400G   9216  swp   -            -            \n"
            "swp5       up            up           400G   9216  swp   -            -            \n"
            "swp6       up            down         400G   9216  swp   -            -            \n"
            "fnm1       up            up           800G   4096  ib    -            -            \n"
            "swp9       up            down         400G   9216  swp   -            -            \n"
        )
        snap = nvue_json_normalizer.normalize_switch_facts(cli_info)

        # Breakout ports swp1s0 & swp1s1 inherit swp1: vendor-pn > part-number, vendor-rev fallback (never Rev. 5.1!)
        for bp in ("swp1s0", "swp1s1"):
            xc = snap.interfaces[bp]["transceiver"]
            self.assertEqual("MMS4X00-NM-T", xc["part_number"])
            self.assertEqual("A2", xc["fw_or_rev"])

        # swp2s0: vendor-pn="N/A" falls back to part-number; fw-version + vendor-rev both present -> fw-version wins!
        xc2 = snap.interfaces["swp2s0"]["transceiver"]
        self.assertEqual("980-9IAH1-00XM00", xc2["part_number"])
        self.assertEqual("46.150.55", xc2["fw_or_rev"])

        # swp3: NA/- PN -> "-"; fw-version="NONE" falls back to active-firmware
        xc3 = snap.interfaces["swp3"]["transceiver"]
        self.assertEqual("-", xc3["part_number"])
        self.assertEqual("70.10.11016", xc3["fw_or_rev"])

        # swp4: fw-version="-" & active-firmware="N/A" fall back to firmware-version
        xc4 = snap.interfaces["swp4"]["transceiver"]
        self.assertEqual("MMA4Z00-NS400", xc4["part_number"])
        self.assertEqual("130.13.0", xc4["fw_or_rev"])

        # swp5: ONLY revision-compliance="Rev. 5.1" present -> FW MUST be "-", NEVER "Rev. 5.1"!
        xc5 = snap.interfaces["swp5"]["transceiver"]
        self.assertEqual("-", xc5["part_number"])
        self.assertEqual("-", xc5["fw_or_rev"])

        # swp6 (status: Absent) & swp9 (module missing completely) -> both PN and FW are "-"
        for absent_if in ("swp6", "swp9"):
            xca = snap.interfaces[absent_if]["transceiver"]
            self.assertEqual("-", xca["part_number"])
            self.assertEqual("-", xca["fw_or_rev"])

        # fnm1: fw-version="2.129.0" beats vendor-rev="A2"
        xc_fnm = snap.interfaces["fnm1"]["transceiver"]
        self.assertEqual("MMS4X00-NM-T", xc_fnm["part_number"])
        self.assertEqual("2.129.0", xc_fnm["fw_or_rev"])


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
                b"\t\t\tN/A\n"
                b"\t\t\tsw1p1pl2: INI PortGuid: 0x0200000000001021 NodeGuid: 0x0200000000001021 Port: 1, 1x200, MTU 5, VLCAP 4\n"
                b"\t\tErrors:\n"
                b"\t\t\tAPort has missing planes:[N/A, sw1p1pl2]\n"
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

    def test_configured_test_names_are_strict_only_and_incomplete_hca_uses_portguid(self) -> None:
        planned = pd.DataFrame([{
            "SrcDevice": "ew-leaf01", "SrcPort_Alias": "sw1p1", "SrcPort": "sw1p1",
            "DstDevice": "gpu-01", "DstPort_Alias": "G1", "DstPort": "mlx5_0",
            "SrcType": "switch", "DstType": "host", "Source-Ref": "H!1",
        }])
        host_csv = self.workdir / "04-host-interfaces.csv"
        guid, other = "0x4813890300bb0011", "0x4813890300bb0012"
        host_csv.write_text(
            "source,hostname,sn,interface,mac,ip,bond_master,timestamp,guid\n"
            f"ufm,gpu-01,,mlx5_0,,,,,{guid}\nufm,gpu-02,,mlx5_0,,,,,{other}\n", encoding="utf-8")
        with isolated_tool_imports(IBDIAGNET_ROOT) as load:
            topology = load("lib.topology")
            for name, port, observed, is_switch, accepted in (
                ("test-001", "mlx5_0", guid, False, False),
                ("test-002", "", guid, False, False),
                ("test-003", "mlx5_0", guid, False, False),
                ("test003", "mlx5_0", guid, False, False),
                ("test-001", "smi2", guid, False, False),
                ("test-001", "mlx5_0", other, False, False),
                ("test-001", "mlx5_0", "", False, False),
                ("test-001", "mlx5_0", guid, True, False),
                ("test-server", "mlx5_0", guid, False, False),
                ("gpu-01", "mlx5_1", guid, False, False),
                ("gpu-02", "mlx5_0", guid, False, False),
                ("gpu-01", "", guid, False, True),
                ("gpu-01", guid, guid, False, True),
                ("gpu-01", guid, "", False, True),
                ("gpu-01", "", other, False, False),
                ("gpu-01", "", "", False, False),
                ("", "", guid, False, True),
                ("", "", guid, True, False),
                ("local", "mlx5_0", guid, False, True),
                ("scott", "mlx5_0", guid, False, True),
                ("scout", "mlx5_0", guid, False, True),
                ("scout", "mlx5_0", "", False, False),
                ("localhost", "mlx5_0", guid, False, True),
                ("unknown-image", "mlx5_0", guid, False, True),
                ("192-0-2-4-node", "mlx5_0", guid, False, True),
            ):
                with self.subTest(name=name, port=port, observed=observed, switch=is_switch):
                    actual = pd.DataFrame([{
                        "SrcDevice": "ew-leaf01", "SrcPort": "sw1p1", "DstDevice": name,
                        "DstPort": port, "_dst_is_sw": is_switch, "_dst_guid": guid, "_dst_port_guid": observed,
                    }])
                    result = topology.compare_links(actual, planned, host_interfaces=host_csv)
                    self.assertEqual(int(accepted), len(result.loose_matching))
                    self.assertEqual(int(not accepted), len(result.miswired))
                    if accepted:
                        self.assertEqual(name, result.loose_matching.iloc[0]["Actual_DstDevice"])
                    if port == "smi2":
                        action = result.miswired.iloc[0]["_cross_wire_action"]
                        self.assertIn("smi2", action)
                        self.assertIn("mlx5_0", action)

            for name in ("gpu-01", "test-001"):
                formal = planned.assign(DstDevice=name)
                exact = pd.DataFrame([dict(SrcDevice="ew-leaf01", SrcPort="sw1p1", DstDevice=name,
                                           DstPort="mlx5_0", _dst_is_sw=False, _dst_port_guid=guid)])
                exact_result = topology.compare_links(exact, formal, host_interfaces=host_csv)
                self.assertEqual(1, len(exact_result.matching))
                self.assertTrue(exact_result.loose_matching.empty)
            # Real db_csv / net_dump parsers must use the port's GUID, not the node's GUID.
            members = self._base_xdr_members()
            dump = "ibdiagnet2/ibdiagnet2.net_dump"
            members[dump] = members[dump].replace(b" : 1 : 101 :", b" : ibB3D0F0HCA0p1s3 : 101 :")
            members["ibdiagnet2/ibdiagnet2.aports"] = b"APort=1 Host=ew-leaf01 Label=sw1p1\n"
            members["ibdiagnet2/ibdiagnet2.db_csv"] += (
                f"START_PORTS\nNodeGUID,PortNum,PortGUID\n0x4813890300aa0001,1,{guid}\nEND_PORTS\n"
            ).encode()
            for filename, data in members.items():
                (self.workdir / Path(filename).name).write_bytes(data.replace(b"srv01", b"test-002"))
            actual = topology.build_actual_links(self.workdir).links
            result = topology.compare_links(actual, planned, host_interfaces=host_csv)
            self.assertTrue(result.loose_matching.empty)
            self.assertEqual(["test-002"], result.miswired["Actual_DstDevice"].tolist())
            for desc in (b"gpu-01", b"scout", b""):
                for filename, data in members.items():
                    (self.workdir / Path(filename).name).write_bytes(data.replace(b"srv01 mlx5_0", desc))
                actual = topology.build_actual_links(self.workdir).links
                result = topology.compare_links(actual, planned, host_interfaces=host_csv)
                self.assertEqual([guid], result.loose_matching["Actual_DstGUID"].tolist(), desc)
            self.assertEqual("ib-validation-rules-v3.1.28-six-categories",
                             ib_topology_provenance.IB_VALIDATION_RULES_VERSION)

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
                        # 6) `scout` on `gpu-noguid-05:G1` (host has NO guid in 04-host-interfaces.csv) -> Unconfirmed_Links (PENDING_HOST_OS)!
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
            "START_PORTS", "NodeGUID,PortNum,PortGUID",
            "0x4813890300111111,1,0x4813890300111111",
            "0x4813890300222222,1,0x4813890300222222",
            "0x4813890300999999,1,0x4813890300999999",
            "0x4813890300440030,1,0x4813890300440030",
            "0x4813890300555555,1,0x4813890300555555",
            "END_PORTS",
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
            for req_sheet in ("Matching_Links", "Loose_Matching_Links", "Miswired_Links", "Down_Links", "Unconfirmed_Links", "Undefined_Links"):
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

            undef_rows = [list(r) for r in wb["Unconfirmed_Links"].iter_rows(values_only=True)]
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

    def test_ib_new_format_down_links_missing_loose_matching_links_rejected_by_provenance(self) -> None:
        """Codex R27 §五.1: IB workbook with `Down_Links` MUST carry `Loose_Matching_Links` (with header row); legacy `Missing_Links` stays allowed."""
        cvt_path = self.workdir / "prov-sheet-cvt.xlsx"
        _write_xlsx_workbook(cvt_path, [("Nodes", [("NodeName",)]), ("Links", [("A-Node",)])])
        _write_cvt_sidecar(cvt_path, self.workdir, inventory_text="[IB-SW]\new-*\n")
        actual_log = self.workdir / "sample_iblinkinfo.log"
        actual_log.write_text("Switch: 0x0200000000001001 ew-leaf01:\n", encoding="utf-8")
        profile_csv = ROOT / "tools/ibdiagnet-analyze-tool/config/port_profiles.csv"

        # 1) Valid new-format workbook (`Down_Links` + `Loose_Matching_Links` with header and 0 data rows) passes!
        valid_new = self.workdir / "valid-new-report.xlsx"
        _write_xlsx_workbook(
            valid_new,
            [
                ("Summary", [("Metric", "Value"), ("Down", 0)]),
                ("Matching_Links", [("ID", "SrcDevice")]),
                ("Unconfirmed_Links", [("ID", "SrcDevice", "Status", "Reason")]),
                ("Undefined_Links", [("ID", "SrcDevice")]),
                ("Loose_Matching_Links", [("ID", "SU/POD", "SrcDevice", "SrcPort", "Expected_DstDevice", "Expected_DstPort")]),
                ("Down_Links", [("ID", "SU/POD", "SrcDevice", "SrcPort", "Expected_DstDevice", "Expected_DstPort")]),
                ("Miswired_Links", [("ID", "SU/POD", "SrcDevice", "SrcPort", "Expected_DstDevice", "Expected_DstPort")]),
            ],
        )
        ib_topology_provenance._check_report_sheets(valid_new)
        ib_topology_provenance.write_report_provenance(valid_new, cvt_path, actual_log, profile_csv)
        self.assertEqual("ib-report-provenance-v1", ib_topology_provenance.read_report_provenance(valid_new)["schema"])

        historical = self.workdir / "historical-five.xlsx"
        wb_old = openpyxl.load_workbook(valid_new)
        try:
            del wb_old["Unconfirmed_Links"]
            wb_old.save(historical)
        finally:
            wb_old.close()
        ib_topology_provenance._check_report_sheets(historical)
        with self.assertRaisesRegex(ib_topology_provenance.ProvenanceError, "Unconfirmed_Links"):
            ib_topology_provenance.write_report_provenance(historical, cvt_path, actual_log, profile_csv)

        # 2) Delete `Loose_Matching_Links` from a new-format workbook with `Down_Links` -> MUST raise `ProvenanceError`!
        wb_tampered = openpyxl.load_workbook(valid_new)
        try:
            del wb_tampered["Loose_Matching_Links"]
            wb_tampered.save(valid_new)
        finally:
            wb_tampered.close()
        with self.assertRaises(ib_topology_provenance.ProvenanceError):
            ib_topology_provenance._check_report_sheets(valid_new)
        with self.assertRaises(ib_topology_provenance.ProvenanceError):
            ib_topology_provenance.read_report_provenance(valid_new)
        no_loose = self.workdir / "missing-loose-sheet-report.xlsx"
        shutil.copy2(valid_new, no_loose)
        with self.assertRaises(ib_topology_provenance.ProvenanceError):
            ib_topology_provenance.write_report_provenance(no_loose, cvt_path, actual_log, profile_csv)

        # 3) `Loose_Matching_Links` exists as an empty worksheet with NO header row -> MUST raise `ProvenanceError`!
        headerless_loose = self.workdir / "headerless-loose-report.xlsx"
        _write_xlsx_workbook(
            headerless_loose,
            [
                ("Summary", [("Metric", "Value")]),
                ("Loose_Matching_Links", []),
                ("Down_Links", [("ID", "SrcDevice")]),
                ("Miswired_Links", [("ID", "SrcDevice")]),
            ],
        )
        with self.assertRaises(ib_topology_provenance.ProvenanceError):
            ib_topology_provenance._check_report_sheets(headerless_loose)

        # 4) Both `Down_Links` and `Missing_Links` present simultaneously -> MUST raise `ProvenanceError`!
        both_sheets = self.workdir / "both-down-and-missing.xlsx"
        _write_xlsx_workbook(
            both_sheets,
            [
                ("Summary", [("Metric", "Value")]),
                ("Loose_Matching_Links", [("ID", "SrcDevice")]),
                ("Down_Links", [("ID", "SrcDevice")]),
                ("Missing_Links", [("ID", "SrcDevice")]),
                ("Miswired_Links", [("ID", "SrcDevice")]),
            ],
        )
        with self.assertRaises(ib_topology_provenance.ProvenanceError):
            ib_topology_provenance._check_report_sheets(both_sheets)

        # 5) Legacy format (`Missing_Links` without `Down_Links` and without `Loose_Matching_Links`) -> passes!
        legacy_only = self.workdir / "legacy-only-missing.xlsx"
        _write_xlsx_workbook(
            legacy_only,
            [
                ("Summary", [("Metric", "Value")]),
                ("Missing_Links", [("ID", "SrcDevice")]),
                ("Miswired_Links", [("ID", "SrcDevice")]),
            ],
        )
        ib_topology_provenance._check_report_sheets(legacy_only)

    def test_r25_35_sim_sources_default_off_across_eth_bcm_and_ib_without_stale_cache_reuse(self) -> None:
        """Codex R27 §三.2 & R28 §五: `oem_lom_sim` / `*_sim` strictly off by default across ETH, BCM sync & IB, zero sim cache reuse."""
        lldp_mod = _load_script_module("v3125_analyze_lldp_sim", ROOT / "tools/lldp-analyze-tool/analyze_lldp.py")
        bcm_mod = _load_script_module("v3125_bcm_sync_sim", ROOT / "tools/bcm-device-sync.py")

        # Ordinary sources are open-ended. Simulated sources still require opt-in.
        sim_csv_text = (
            "source,hostname,sn,interface,mac,ip,bond_master,timestamp,guid\n"
            "bcm,gpu-trusted-01,SN01,eth0,02:00:00:aa:00:01,192.0.2.11,,2026-12-27T00:00:00Z,0x4813890300111111\n"
            "oem_lom_sim,gpu-sim-02,SN02,eth0,02:00:00:bb:00:02,192.0.2.12,,2026-12-27T00:00:00Z,0x4813890300222222\n"
            "redfish_sim,gpu-sim-03,SN03,rf0,02:00:00:cc:00:03,192.0.2.13,,2026-12-27T00:00:00Z,\n"
        )
        with self.assertRaises(bcm_mod.BcmSyncError):
            bcm_mod.parse_host_interfaces_csv_text(sim_csv_text)
        parsed_sim = bcm_mod.parse_host_interfaces_csv_text(sim_csv_text, allow_sim_sources=True)
        self.assertEqual(3, len(parsed_sim))

        bcm_proj = self.workdir / "bcm-sim-proj"
        bcm_proj.mkdir(parents=True)
        (bcm_proj / "01-global.yaml").write_text("schema_version: 2\n", encoding="utf-8")
        sim_import_file = self.workdir / "incoming-sim.csv"
        sim_import_file.write_text(sim_csv_text, encoding="utf-8")
        bcm_script = ROOT / "tools/bcm-device-sync.py"
        bcm_deny = subprocess.run(
            [sys.executable, "-B", str(bcm_script), "--project-dir", str(bcm_proj), "--from-file", str(sim_import_file)],
            cwd=ROOT, capture_output=True, text=True, timeout=30, check=False,
        )
        self.assertNotEqual(0, bcm_deny.returncode)
        bcm_allow = subprocess.run(
            [sys.executable, "-B", str(bcm_script), "--project-dir", str(bcm_proj), "--from-file", str(sim_import_file), "--allow-sim-sources"],
            cwd=ROOT, capture_output=True, text=True, timeout=30, check=False,
        )
        self.assertEqual(0, bcm_allow.returncode, bcm_allow.stdout + bcm_allow.stderr)

        # --- Part B: `analyze_lldp.py` default skips `oem_lom_sim`, warns `[sim_source_ignored]`, enables on `--allow-sim-sources`,
        #             and NEVER reuses simulation XLSX when switched back to production mode! ---
        eth_proj = self.workdir / "eth-sim-proj"
        (eth_proj / "p2p-rules").mkdir(parents=True)
        (eth_proj / "99-output-p2p").mkdir(parents=True)
        (eth_proj / "p2p-rules/01-inventory.log").write_text("[Eth-SW]\noob-sw*\n[Server]\ngpu-*\n", encoding="utf-8")
        (eth_proj / "p2p-rules/02-port-mapping.log").write_text("[Eth-SW]\nswp#,swp#\n[Server]\neth0,eth0\n", encoding="utf-8")
        (eth_proj / "p2p-rules/03-splitter.log").write_text("# splitter\n", encoding="utf-8")
        eth_host_csv = eth_proj / "04-host-interfaces.csv"
        eth_host_csv.write_text(sim_csv_text, encoding="utf-8")

        idx_prod, warns_prod = lldp_mod.load_host_interfaces_index(eth_host_csv)
        self.assertEqual({"gpu-trusted-01"}, set(idx_prod.by_host.keys()))
        self.assertEqual(2, sum(1 for w in warns_prod if "[sim_source_ignored]" in w), warns_prod)

        idx_sim, warns_sim = lldp_mod.load_host_interfaces_index(eth_host_csv, allow_sim_sources=True)
        self.assertIn("gpu-sim-02", idx_sim.by_host)
        self.assertEqual([], [w for w in warns_sim if "[sim_source_ignored]" in w])

        dot_file = eth_proj / "99-output-p2p/simcheck-lldpq.dot"
        dot_file.write_text('"oob-sw01":"swp1" -- "gpu-sim-02":"eth0"\n', encoding="utf-8")
        eth_sw_info = (
            "====================================================\n"
            "Device:       oob-sw01\n"
            "Switch Type:  ETH (SN2201)\n"
            "Collect Time: 2026-12-27 02:00:00\n"
            "====================================================\n\n"
            "####################################################\n"
            "# Execute Command: nv show interface\n"
            "####################################################\n"
            "Interface  Admin Status  Oper Status  Speed  MTU   Type  Remote Host  Remote Port  Summary\n"
            "---------  ------------  -----------  -----  ----  ----  -----------  -----------  -------\n"
            "swp1       up            up           1G     9216  swp                             \n\n"
            "####################################################\n"
            "# Execute Command: bridge fdb show\n"
            "####################################################\n"
            "02:00:00:bb:00:02 dev swp1 vlan 10 master br_default\n\n"
            "====================================================\n"
            "# Collect complete\n"
            "====================================================\n"
        ).encode("utf-8")
        eth_arch = _write_tar_gz(eth_proj / "20261227-0200-prod.tar.gz", {"oob-sw01.info": eth_sw_info})
        eth_payload = eth_proj / "eth-payload.json"
        eth_xlsx = eth_proj / "99-output-p2p/20261227-0200-prod-ethernet-topology-validation.xlsx"
        lldp_py = ROOT / "tools/lldp-analyze-tool/analyze_lldp.py"

        # 1) Default production mode: `oem_lom_sim` ignored -> 0 Loose_Matching_Links, 1 Unconfirmed_Links
        r_eth_prod1 = subprocess.run(
            [
                sys.executable, "-B", str(lldp_py),
                "--project-dir", str(eth_proj),
                "--archive", str(eth_arch),
                "--dot", str(dot_file),
                "--output-dir", str(eth_proj / "99-output-p2p"),
                "--payload-json", str(eth_payload),
            ],
            cwd=ROOT, capture_output=True, text=True, timeout=60, check=False,
        )
        self.assertIn(r_eth_prod1.returncode, (0, 1), r_eth_prod1.stdout + r_eth_prod1.stderr)
        doc_prod1 = json.loads(eth_payload.read_text(encoding="utf-8"))
        self.assertIs(False, doc_prod1["provenance"]["allow_sim_sources"])
        self.assertEqual("false", lldp_mod.read_eth_report_provenance(eth_xlsx)["lldp_prov_allow_sim_sources"])
        wb_ep1 = openpyxl.load_workbook(eth_xlsx, data_only=True)
        try:
            self.assertEqual(1, wb_ep1["Loose_Matching_Links"].max_row)
            self.assertEqual(2, wb_ep1["Unconfirmed_Links"].max_row)
            self.assertEqual(1, wb_ep1["Undefined_Links"].max_row)
        finally:
            wb_ep1.close()

        # 2) `--allow-sim-sources`: `oem_lom_sim` enabled -> 1 Loose_Matching_Links, provenance marks `allow_sim_sources=True`
        r_eth_sim = subprocess.run(
            [
                sys.executable, "-B", str(lldp_py),
                "--project-dir", str(eth_proj),
                "--archive", str(eth_arch),
                "--dot", str(dot_file),
                "--output-dir", str(eth_proj / "99-output-p2p"),
                "--payload-json", str(eth_payload),
                "--allow-sim-sources",
            ],
            cwd=ROOT, capture_output=True, text=True, timeout=60, check=False,
        )
        self.assertEqual(0, r_eth_sim.returncode, r_eth_sim.stdout + r_eth_sim.stderr)
        self.assertNotIn("[SKIPPED]", r_eth_sim.stdout)
        doc_sim = json.loads(eth_payload.read_text(encoding="utf-8"))
        self.assertIs(True, doc_sim["provenance"]["allow_sim_sources"])
        self.assertNotEqual(doc_prod1["provenance"]["provenance_sha256"], doc_sim["provenance"]["provenance_sha256"])
        self.assertEqual("true", lldp_mod.read_eth_report_provenance(eth_xlsx)["lldp_prov_allow_sim_sources"])
        wb_esim = openpyxl.load_workbook(eth_xlsx, data_only=True)
        try:
            self.assertEqual(2, wb_esim["Loose_Matching_Links"].max_row)
        finally:
            wb_esim.close()

        # 3) Switch back to default production mode: MUST NOT reuse simulation XLSX (`[SKIPPED]` absent)!
        r_eth_prod2 = subprocess.run(
            [
                sys.executable, "-B", str(lldp_py),
                "--project-dir", str(eth_proj),
                "--archive", str(eth_arch),
                "--dot", str(dot_file),
                "--output-dir", str(eth_proj / "99-output-p2p"),
                "--payload-json", str(eth_payload),
            ],
            cwd=ROOT, capture_output=True, text=True, timeout=60, check=False,
        )
        self.assertIn(r_eth_prod2.returncode, (0, 1), r_eth_prod2.stdout + r_eth_prod2.stderr)
        self.assertNotIn("[SKIPPED]", r_eth_prod2.stdout)
        self.assertEqual("false", lldp_mod.read_eth_report_provenance(eth_xlsx)["lldp_prov_allow_sim_sources"])
        wb_ep2 = openpyxl.load_workbook(eth_xlsx, data_only=True)
        try:
            self.assertEqual(1, wb_ep2["Loose_Matching_Links"].max_row)
        finally:
            wb_ep2.close()

        # --- Part C: IB `analyze.py` + `ib_topology_provenance.py` default-off -> `--allow-sim-sources` -> default-off `[STALE]` recompute! ---
        ib_proj = self.workdir / "ib-sim-proj"
        ib_out = ib_proj / "99-output-p2p"
        ib_out.mkdir(parents=True)
        (ib_proj / "04-host-interfaces.csv").write_text(sim_csv_text, encoding="utf-8")
        ib_cvt = ib_out / "sim-cvt.xlsx"
        _write_xlsx_workbook(
            ib_cvt,
            [
                (
                    "Nodes",
                    [
                        ("FabricId", "Rack", "Unit", "NodeName", "NodeType", "NodeModel", "ServerProfile", "Managed"),
                        ("fab1", "R01", 40, "ew-leaf01", "switch", "Q3400_RA", "", "yes"),
                        ("fab1", "R02", 11, "gpu-sim-02", "host", "GB300", "GB300_CX8", "no"),
                    ],
                ),
                ("DC Floor Layout", [("DataHall", "ScalableUnit", "Rack"), ("DH1", "SU1", "R01"), ("DH1", "SU1", "R02")]),
                (
                    "Links",
                    [
                        ("Protocol", "A-Node", "A-Port", "Z-Node", "Z-Port", "Source-Ref"),
                        ("ib", "ew-leaf01", "sw1p1", "gpu-sim-02", "G1", "SIM!1"),
                    ],
                ),
                (
                    "Server Profile",
                    [
                        ("ServerProfile", "PhysicalPort", "RDMAName", "CustomNICName", "NICOSName", "PCIAddress"),
                        ("GB300_CX8", "G1", "eth0", "", "eth0", "0000:03:00.0"),
                    ],
                ),
            ],
        )
        _write_cvt_sidecar(ib_cvt, self.workdir, inventory_text="[IB-SW]\new-*\n[GB300]\ngpu-*\n")
        g_sw = "0x0200000000001001"
        ib_tgz = _write_tar_gz(
            ib_out / "20261227-0200-prod-0123456789abcdef_ufm01_ibdiagnet2.tgz",
            {
                "ibdiagnet2/ibdiagnet2.aports": b"APort=1 Host=ew-leaf01 Label=sw1p1\n",
                "ibdiagnet2/ibdiagnet2.db_csv": (
                    "START_NODES\nNodeGUID,NodeType,NodeDesc,SystemImageGUID\n"
                    f"{g_sw},2,MF0;ew-leaf01:Q3400_RA/U1,{g_sw}\n"
                    "0x4813890300222222,1,scout eth0,0x4813890300222222\nEND_NODES\n"
                    "START_PORTS\nNodeGUID,PortNum,PortGUID\n0x4813890300222222,1,0x4813890300222222\nEND_PORTS\n"
                ).encode("utf-8"),
                "ibdiagnet2/ibdiagnet2.net_dump": (
                    f'"MF0;ew-leaf01:Q3400_RA/U1", Mellanox, {g_sw}, LID 11\n'
                    "# : IB# : Sta : PhysSta : MTU : LWA : LSA : FEC mode : Retran : Neighbor Guid : N# : NLID : Neighbor Description\n"
                    'sw1p1 : 1 : ACT : LINK UP : 5 : 4x : 200 : RS : NO-RTR : 0x4813890300222222 : 1 : 101 : "scout eth0"\n'
                ).encode("utf-8"),
                "ibdiagnet2/ibdiagnet2.net_dump_ext": (
                    "Ty : # : #IB : GUID : LID : Sta : PhysSta : LWA : LSA : Conn LID (#) : "
                    "FEC mode : RTR : Raw BER : Effective BER : Symbol BER : Symbol Err : Effective Err : Node Desc\n"
                    f'SW : sw1p1 : 1 : {g_sw} : 11 : ACT : LINK UP : 4x : 200 : 101 : RS : NO-RTR : 1e-12 : 1e-17 : 1e-18 : 0 : 0 : "MF0;ew-leaf01:Q3400_RA/U1"\n'
                ).encode("utf-8"),
            },
        )
        _ = ib_tgz
        ib_report = ib_out / "20261227-0200-prod-0123456789abcdef_ufm01-ibdiagnet-topology-validation.xlsx"
        analyzer_py = ROOT / "tools/ibdiagnet-analyze-tool/analyze.py"

        # 1) Default production mode: `oem_lom_sim` skipped -> 0 Loose_Matching_Links
        ib_r_prod1 = subprocess.run(
            [sys.executable, "-B", str(analyzer_py), str(ib_out), "--output", str(ib_out)],
            cwd=ROOT, capture_output=True, text=True, timeout=60, check=False,
        )
        self.assertEqual(0, ib_r_prod1.returncode, ib_r_prod1.stdout + ib_r_prod1.stderr)
        wb_ib1 = openpyxl.load_workbook(ib_report, data_only=True)
        try:
            self.assertEqual(1, wb_ib1["Loose_Matching_Links"].max_row)
            self.assertEqual(2, wb_ib1["Unconfirmed_Links"].max_row)
            self.assertEqual(1, wb_ib1["Undefined_Links"].max_row)
        finally:
            wb_ib1.close()

        # 2) `--allow-sim-sources`: `oem_lom_sim` enabled -> 1 Loose_Matching_Links; default `read_report_provenance` rejects it!
        ib_r_sim = subprocess.run(
            [sys.executable, "-B", str(analyzer_py), str(ib_out), "--output", str(ib_out), "--allow-sim-sources"],
            cwd=ROOT, capture_output=True, text=True, timeout=60, check=False,
        )
        self.assertEqual(0, ib_r_sim.returncode, ib_r_sim.stdout + ib_r_sim.stderr)
        self.assertIn("[STALE]", ib_r_sim.stdout)
        wb_ib_sim = openpyxl.load_workbook(ib_report, data_only=True)
        try:
            self.assertEqual(2, wb_ib_sim["Loose_Matching_Links"].max_row)
        finally:
            wb_ib_sim.close()
        self.assertIs(True, ib_topology_provenance.read_report_provenance(ib_report, allow_sim_sources=True)["allow_sim_sources"])
        with self.assertRaises(ib_topology_provenance.ProvenanceError):
            ib_topology_provenance.read_report_provenance(ib_report)

        # 3) Switch back to default production mode -> `[STALE]` recompute (NOT `[SKIPPED]`!), Loose_Matching_Links cleared!
        ib_r_prod2 = subprocess.run(
            [sys.executable, "-B", str(analyzer_py), str(ib_out), "--output", str(ib_out)],
            cwd=ROOT, capture_output=True, text=True, timeout=60, check=False,
        )
        self.assertEqual(0, ib_r_prod2.returncode, ib_r_prod2.stdout + ib_r_prod2.stderr)
        self.assertIn("[STALE]", ib_r_prod2.stdout)
        self.assertNotIn("[SKIPPED]", ib_r_prod2.stdout)
        self.assertIs(False, ib_topology_provenance.read_report_provenance(ib_report)["allow_sim_sources"])
        wb_ib2 = openpyxl.load_workbook(ib_report, data_only=True)
        try:
            self.assertEqual(1, wb_ib2["Loose_Matching_Links"].max_row)
        finally:
            wb_ib2.close()

        # R28-04: repeat the same positive FDB and PortGUID fixtures as ordinary
        # registered sources. Neither workflow may require the simulation flag.
        for source in ("data", "site-import"):
            with self.subTest(source=source):
                registered = sim_csv_text.replace("oem_lom_sim,", source + ",").replace("redfish_sim,", "site,")
                eth_host_csv.write_text(registered, encoding="utf-8")
                eth_run = subprocess.run(r_eth_prod1.args, cwd=ROOT, capture_output=True, text=True, timeout=60)
                self.assertIn(eth_run.returncode, (0, 1), eth_run.stderr)
                workbook = openpyxl.load_workbook(eth_xlsx, read_only=True)
                try:
                    self.assertEqual(2, workbook["Loose_Matching_Links"].max_row)
                finally:
                    workbook.close()
                ib_csv = ib_proj / "04-host-interfaces.csv"
                ib_csv.write_text(registered, encoding="utf-8")
                ib_run = subprocess.run(ib_r_prod2.args, cwd=ROOT, capture_output=True, text=True, timeout=60)
                self.assertEqual(0, ib_run.returncode, ib_run.stderr)
                workbook = openpyxl.load_workbook(ib_report, read_only=True)
                try:
                    self.assertEqual(2, workbook["Loose_Matching_Links"].max_row)
                finally:
                    workbook.close()
                before = ib_topology_provenance.capture_host_interfaces_guid_summary(host_interfaces=ib_csv)
                self.assertEqual(2, before["guid_count"])
                ib_csv.write_text(registered.replace("0x4813890300222222", "0x4813890300333333"))
                after = ib_topology_provenance.capture_host_interfaces_guid_summary(host_interfaces=ib_csv)
                self.assertNotEqual(before["guid_sha256"], after["guid_sha256"])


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
                ("Unconfirmed_Links", [eth_headers,
                    ["100004", "SU1", "leaf01", "swp4", "gpu04", "eth0", "NO_LLDP", "up without LLDP", "", "", "L!5"]]),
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
        self.assertEqual("NO_LLDP", res_new["unconfirmed_links"][0]["Status"])
        self.assertEqual([], res_old["unconfirmed_links"])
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
                "unconfirmed_links": [
                    {"device_a": "leaf01", "interface_a": "swp4", "device_b": "gpu04", "interface_b": "eth0",
                     "status": "NO_LLDP", "detail": "up without LLDP"},
                ],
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
        self.assertEqual("WARNING", by_port[("leaf01", "swp4")]["status"])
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

        # R26-28: inventory uses the UFM login FQDN, while the DOT uses the P2P name.
        with (proj / "02-devices_config.csv").open("a", encoding="utf-8") as f:
            f.write("ufm01.lab.example,server_ufm,NA,192.0.2.41,24,192.0.2.1,02:00:00:10:00:41\n")
        (proj / "04-device-aliases.csv").write_text(
            "Source,P2P Device Name,Alias,Generator Name\n"
            "bcm,ufm-01,ufm01.lab.example,\nufm,ufm-01,ufm01,\n", encoding="utf-8",
        )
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
            "bcm,gpu01,SN01,mlx5_0,02:00:00:00:01:01,,,2026-12-25T00:05:00Z,0x4813890300222222\n"
            "bcm,gpu01,,rf0,02:00:00:00:99:99,,,,\n"
            "bcm,gpu02,,rf0,02:00:00:00:99:99,,,,\n",
            encoding="utf-8",
        )
        out_buf2, err_buf2 = io.StringIO(), io.StringIO()
        with redirect_stdout(out_buf2), redirect_stderr(err_buf2):
            rc2 = self.topo_mod.run_topology_refresh(project=proj, scope="prod", as_json=True, http_root=repo)
        self.assertEqual(0, rc2)
        j2 = json.loads(out_buf2.getvalue())
        self.assertTrue(j2["p2p_conversion_reused"])
        snap2_bytes = snap_path.read_bytes()
        self.assertNotEqual(snap1_bytes, snap2_bytes)
        self.assertIn("[WARN]", err_buf2.getvalue())
        self.assertIn("02:00:00:00:99:99", err_buf2.getvalue())
        self.assertEqual(1, len(j2["duplicate_mac_warnings"]))
        self.assertEqual(j2["duplicate_mac_warnings"], json.loads(snap2_bytes)["host_interfaces"]["duplicate_mac_warnings"])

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
        #    `generate-monitor-html.py` NOT called, and previous `active-topology-snapshot.json` preserved!
        html_count_before_mut = len(html_calls.read_text(encoding="utf-8").splitlines())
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
        self.assertEqual(html_count_before_mut, len(html_calls.read_text(encoding="utf-8").splitlines()), "monitor.html must NOT be regenerated when inputs mutated mid-flight!")
        self.assertEqual(snap2_bytes, snap_path.read_bytes())

        # 5) Round 5 (`R29-08`): Input mutation AFTER `generate-monitor-html.py` writes HTML/summary/bundle
        #    but BEFORE final post-HTML snapshot gate -> returns `rc=1`, preserves `active-topology-snapshot.json`,
        #    and explicitly flags `stale_or_mutated_during_html_refresh` (`html_published_before_abort=True`)!
        p2p_wb_bytes_before = (proj / "p2p/fabric-v1.0.xlsx").read_bytes()
        (repo / "monitor/generate-monitor-html.py").write_text(
            "#!/usr/bin/env python3\n"
            "import os\n"
            "from pathlib import Path\n"
            "OUTPUT = Path('monitor.html')\n"
            f"def main(scope='prod', convert_p2p=False):\n"
            f"    Path({str(html_calls)!r}).open('a', encoding='utf-8').write(scope + '\\n')\n"
            "    OUTPUT.parent.mkdir(parents=True, exist_ok=True)\n"
            "    OUTPUT.write_text('<html>gen-during-html-mut</html>\\n', encoding='utf-8')\n"
            "    (OUTPUT.parent / 'summary.json').write_text('{\"gen\":\"during-html-mut\"}\\n', encoding='utf-8')\n"
            "    (OUTPUT.parent / 'eth_val.bin').write_bytes(b'MDB1-during-html-mut')\n"
            "    mut_target = os.environ.get('TEST_MUTATE_DURING_HTML', '')\n"
            "    if mut_target:\n"
            "        p = Path(mut_target)\n"
            "        p.write_text(p.read_text(encoding='utf-8') + '# mutated-after-html-publish\\n', encoding='utf-8')\n"
            "if __name__ == '__main__':\n"
            "    main()\n",
            encoding="utf-8",
        )
        # Restore clean `04-host-interfaces.csv` matching a valid baseline first, then trigger late mutation:
        (proj / "04-host-interfaces.csv").write_text(
            "source,hostname,sn,interface,mac,ip,bond_master,timestamp,guid\n"
            "bcm,gpu01,SN01,mlx5_0,02:00:00:00:01:01,,,2026-12-25T00:05:00Z,0x4813890300222222\n",
            encoding="utf-8",
        )
        html_count_before_r5 = len(html_calls.read_text(encoding="utf-8").splitlines())
        out_buf5 = io.StringIO()
        os.environ["TEST_MUTATE_DURING_HTML"] = str(proj / "04-host-interfaces.csv")
        try:
            with redirect_stdout(out_buf5), redirect_stderr(io.StringIO()):
                rc5 = self.topo_mod.run_topology_refresh(project=proj, scope="prod", as_json=True, http_root=repo)
        finally:
            os.environ.pop("TEST_MUTATE_DURING_HTML", None)

        self.assertEqual(1, rc5)
        j5 = json.loads(out_buf5.getvalue())
        self.assertFalse(j5["ok"])
        self.assertEqual("partial_refresh_failed", j5["status"])
        self.assertEqual("stale_or_mutated_during_html_refresh", j5["reason"])
        self.assertEqual("stale_or_mutated_during_html_refresh", j5["risk_flag"])
        self.assertTrue(j5["html_published_before_abort"])
        self.assertTrue(j5["active_topology_snapshot_preserved"])
        self.assertIn("stale_or_mutated_during_html_refresh", j5["error"])
        # Item-by-item artifact audit:
        # - `generate-monitor-html.py` DID run once and wrote HTML/summary/bundle before post-HTML gate caught mutation
        self.assertEqual(html_count_before_r5 + 1, len(html_calls.read_text(encoding="utf-8").splitlines()))
        # - `active-topology-snapshot.json` and `p2p.xlsx` workbook were NEVER advanced/corrupted!
        self.assertEqual(snap2_bytes, snap_path.read_bytes(), "active-topology-snapshot.json must NOT advance on post-HTML input mutation!")
        self.assertEqual(p2p_wb_bytes_before, (proj / "p2p/fabric-v1.0.xlsx").read_bytes())

        # Also verify non-JSON stderr log explicitly surfaces `stale_or_mutated_during_html_refresh`:
        err_buf5_txt = io.StringIO()
        os.environ["TEST_MUTATE_DURING_HTML"] = str(proj / "04-device-aliases.csv")
        try:
            with redirect_stdout(io.StringIO()), redirect_stderr(err_buf5_txt):
                rc5_txt = self.topo_mod.run_topology_refresh(project=proj, scope="prod", as_json=False, http_root=repo)
        finally:
            os.environ.pop("TEST_MUTATE_DURING_HTML", None)
        self.assertEqual(1, rc5_txt)
        self.assertIn("stale_or_mutated_during_html_refresh", err_buf5_txt.getvalue())
        self.assertEqual(snap2_bytes, snap_path.read_bytes())

        # Subsequent clean `run_topology_refresh` after inputs stabilize converges snapshot + HTML cleanly:
        out_buf6 = io.StringIO()
        with redirect_stdout(out_buf6), redirect_stderr(io.StringIO()):
            rc6 = self.topo_mod.run_topology_refresh(project=proj, scope="prod", as_json=True, http_root=repo)
        self.assertEqual(0, rc6, out_buf6.getvalue())
        j6 = json.loads(out_buf6.getvalue())
        self.assertTrue(j6["ok"])
        snap6_doc = json.loads(snap_path.read_text(encoding="utf-8"))
        self.assertEqual(j6["input_snapshot_sha256"], snap6_doc["input_snapshot_sha256"])

    def test_same_source_duplicate_mac_warns_and_preserves_independent_guid_checks(self) -> None:
        _, proj = self._create_mini_project()
        path = proj / "04-host-interfaces.csv"
        raw = (
            "source,hostname,sn,interface,mac,ip,bond_master,timestamp,guid\n"
            "bcm,gpu01,,rf0,02:00:00:aa:bb:01,,,,0x4813890300111111\n"
            "# preserve physical line numbers\n"
            "BCM,gpu02,,rf0,02-00-00-AA-BB-01,,,,0x4813890300222222\n"
            "manual,gpu03,,eth0,02:00:00:aa:bb:01,,,,\n"
        )
        path.write_text(raw, encoding="utf-8")
        info = self.topo_mod._validate_host_interfaces_precheck(path)
        self.assertEqual(3, info["row_count"])
        self.assertEqual(1, len(info["duplicate_mac_warnings"]))
        msg = info["duplicate_mac_warnings"][0]
        for token in ("source=bcm", "line 2", "line 4", "gpu01:rf0", "gpu02:rf0"):
            self.assertIn(token, msg)
        self.assertNotIn("gpu03", msg)
        self.assertEqual(raw, path.read_text(encoding="utf-8"))
        path.write_text(raw.replace("0300222222", "0300111111"), encoding="utf-8")
        with self.assertRaisesRegex(self.topo_mod.TopologyRefreshError, "PortGUID"):
            self.topo_mod._validate_host_interfaces_precheck(path)

    def test_custom_source_survives_full_bcm_sync_and_topology_precheck(self):
        bcm = _load_script_module("v3128_bcm_sources", ROOT / "tools/bcm-device-sync.py")
        path = self.workdir / "04-host-interfaces.csv"
        header = "source,hostname,sn,interface,mac,ip,bond_master,timestamp,guid\n"
        for source in ("bcm", "manual", "oem", "ufm", "redfish", "data", "site-import", "rogue_source"):
            with self.subTest(source=source):
                text = header + f" {source.upper()} ,gpu01,S01,eth0,02:00:00:00:01:01,,,,\n"
                path.write_text(text)
                self.assertEqual(1, self.topo_mod._validate_host_interfaces_precheck(path)["row_count"])
                rows = bcm.parse_host_interfaces_csv_text(text)
                self.assertEqual(source, rows[0].source)
                if source != "bcm":
                    kept, _ = bcm.reconcile_host_interfaces(rows, [], full_bcm_snapshot=True,
                                                            now_iso="2026-12-31T00:00:00Z")
                    self.assertEqual(rows, kept)
        with self.assertRaises(bcm.BcmSyncError):
            bcm.parse_host_interfaces_csv_text(header + " ,gpu01,S01,eth0,02:00:00:00:01:01,,,,\n")

    def test_topology_refresh_host_interfaces_strict_precheck_and_allow_sim_forwarding(self) -> None:
        """Codex R27 §五.2–3: `_validate_host_interfaces_precheck` blocks empty or unauthorized simulated sources, bad MAC/GUID & cross-source owner conflicts and duplicate GUIDs with exact line numbers."""
        from contextlib import redirect_stderr, redirect_stdout

        repo, proj = self._create_mini_project()
        host_csv = proj / "04-host-interfaces.csv"

        # Same-device shared MAC (e.g. `bond0` + active slave `eth0` on `gpu01`) is valid!
        host_csv.write_text(
            "source,hostname,sn,interface,mac,ip,bond_master,timestamp,guid\n"
            "bcm,gpu01,SN01,bond0,02:00:00:00:01:01,192.0.2.10,,2026-12-27T00:00:00Z,\n"
            "bcm,gpu01,SN01,eth0,02:00:00:00:01:01,,bond0,2026-12-27T00:00:00Z,0x4813890300111111\n",
            encoding="utf-8",
        )
        ok_info = self.topo_mod._validate_host_interfaces_precheck(host_csv)
        self.assertEqual(2, ok_info["row_count"])

        # Each malformed / conflicting row must raise `TopologyRefreshError` naming its exact physical line number!
        invalid_cases = [
            (
                "sim_source_rejected_by_default",
                "source,hostname,sn,interface,mac,ip,bond_master,timestamp,guid\n"
                "# comment on line 2\n"
                "oem_lom_sim,gpu01,SN01,eth0,02:00:00:00:01:01,,,2026-12-27T00:00:00Z,\n",
                3,
            ),
            (
                "empty_source",
                "source,hostname,sn,interface,mac,ip,bond_master,timestamp,guid\n"
                "  ,gpu01,SN01,eth0,02:00:00:00:01:01,,,2026-12-27T00:00:00Z,\n",
                2,
            ),
            (
                "malformed_mac",
                "source,hostname,sn,interface,mac,ip,bond_master,timestamp,guid\n"
                "bcm,gpu01,SN01,eth0,zz:11:22:33:44:55,,,2026-12-27T00:00:00Z,\n",
                2,
            ),
            (
                "multicast_mac",
                "source,hostname,sn,interface,mac,ip,bond_master,timestamp,guid\n"
                "bcm,gpu01,SN01,eth0,01:00:5e:00:00:01,,,2026-12-27T00:00:00Z,\n",
                2,
            ),
            (
                "zero_guid",
                "source,hostname,sn,interface,mac,ip,bond_master,timestamp,guid\n"
                "bcm,gpu01,SN01,mlx5_0,,,,2026-12-27T00:00:00Z,0x0000000000000000\n",
                2,
            ),
            (
                "malformed_guid",
                "source,hostname,sn,interface,mac,ip,bond_master,timestamp,guid\n"
                "bcm,gpu01,SN01,mlx5_0,,,,2026-12-27T00:00:00Z,0x1234\n",
                2,
            ),
            (
                "cross_source_conflicting_mac_owners",
                "source,hostname,sn,interface,mac,ip,bond_master,timestamp,guid\n"
                "bcm,gpu01,SN01,eth0,02:00:00:aa:bb:01,,,2026-12-27T00:00:00Z,\n"
                "# blank/comment line 3\n"
                "manual,gpu02,SN02,eth0,02:00:00:aa:bb:01,,,2026-12-27T00:00:00Z,\n",
                4,
            ),
            (
                "cross_device_duplicate_guid",
                "source,hostname,sn,interface,mac,ip,bond_master,timestamp,guid\n"
                "bcm,gpu01,SN01,mlx5_0,,,,2026-12-27T00:00:00Z,0x4813890300111111\n"
                "ufm,gpu02,SN02,mlx5_0,,,,2026-12-27T00:00:00Z,0x4813890300111111\n",
                3,
            ),
        ]
        for label, csv_body, expected_lineno in invalid_cases:
            with self.subTest(case=label):
                host_csv.write_text(csv_body, encoding="utf-8")
                with self.assertRaises(self.topo_mod.TopologyRefreshError) as err_ctx:
                    self.topo_mod._validate_host_interfaces_precheck(host_csv)
                self.assertIn(f"第 {expected_lineno} 行", str(err_ctx.exception))

        # Verify `--allow-sim-sources` passes precheck on `oem_lom_sim` AND forwards `HTTP_ALLOW_SIM_SOURCES=1` to child `--topology-only` subprocesses!
        host_csv.write_text(
            "source,hostname,sn,interface,mac,ip,bond_master,timestamp,guid\n"
            "oem_lom_sim,gpu01,SN01,eth0,02:00:00:00:01:01,,,2026-12-27T00:00:00Z,0x4813890300111111\n",
            encoding="utf-8",
        )
        eth_arch = _write_tar_gz(proj / "99-output-monitor/ethernet/eth-info/20261227-0300-prod.tar.gz", {"collection.json": b"{}"})
        env_seen_file = self.workdir / "child-sim-env.txt"
        (repo / "ethernet/monitor").mkdir(parents=True, exist_ok=True)
        (repo / "ethernet/monitor/post-collect.py").write_text(
            "#!/usr/bin/env python3\n"
            "import os, sys\n"
            "from pathlib import Path\n"
            f"ARCH = Path({str(eth_arch)!r})\n"
            "def discover_newest_eth_archive(d, env): return ARCH, env\n"
            "if __name__ == '__main__':\n"
            f"    Path({str(env_seen_file)!r}).write_text(os.environ.get('HTTP_ALLOW_SIM_SOURCES', 'unset'), encoding='utf-8')\n"
            "    sys.exit(0)\n",
            encoding="utf-8",
        )
        out_sim = io.StringIO()
        with redirect_stdout(out_sim), redirect_stderr(io.StringIO()):
            rc_sim = self.topo_mod.main(["-p", str(proj), "--scope", "prod", "--allow-sim-sources", "--json"])
        # Note: `main` resolves against `HTTP_ROOT`, so also verify `run_topology_refresh(..., allow_sim_sources=True, http_root=repo)`
        _ = rc_sim
        out_sim2 = io.StringIO()
        with redirect_stdout(out_sim2), redirect_stderr(io.StringIO()):
            rc_sim2 = self.topo_mod.run_topology_refresh(
                project=proj, scope="prod", as_json=True, http_root=repo, allow_sim_sources=True
            )
        self.assertEqual(0, rc_sim2, out_sim2.getvalue())
        self.assertEqual("1", env_seen_file.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
