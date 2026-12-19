"""v3.1.16 WT-2E (.16 §5.2 WP-5 FORMAT + .16 §5.3 BUG-08 #3 & #4):
Bringup human-readable range compression, NVOS port selector whitelist, and /etc/ufm-release quote stripping.

Verifies:
1. BUG-08 #3: initial-setup.py::_management_selector_ports returns () for NVOS data & split ports
   (sw1p1, sw32p2s0, sw1p1-64, sw32p2s0-3), NVLink ports (acp1, acp1-36), and management VRF ("mgmt"),
   while keeping eth0/eth1/eth0-1 reserved and eth*/swp*/eth0-2/unknown selectors fail-closed (None).
2. BUG-08 #4: ufm-setup-upgrade.py strips surrounding single/double quotes and whitespace from
   UFM_APPLIANCE= across all 4 /etc/ufm-release scripts (upgrade_status_script, upgrade_start_script
   including [ "$before" = ... ], upgrade_probe_script, ha_check_script) and Python kv/HA helpers.
3. WP-5 FORMAT: R-002 compress() on ufm-setup-upgrade.py & initial-setup.py pure same-status host-only
   summaries with 100% R-003 selector round-trip fidelity, preserving root_grade plain-list red line,
   ATTENTION REQUIRED per-device port/stage rows, Q-168 3-module limit, and standalone Leaf fallback.
"""
from __future__ import annotations

from contextlib import ExitStack
import io
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import zipfile
from xml.sax.saxutils import escape

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from test_cases.module_loader import load_script  # noqa: E402
from tools import hostname_ranges as HR  # noqa: E402

INITIAL_PATH = ROOT / "infiniband/bringup/xdr-initial-setup/initial-setup.py"
UFM_PATH = ROOT / "infiniband/bringup/ufm-setup-upgrade/ufm-setup-upgrade.py"

INITIAL = load_script("v3116_wt2e_initial_setup", INITIAL_PATH)
UFM = load_script("v3116_wt2e_ufm_setup_upgrade", UFM_PATH)

DOMAIN = "site16.example.test"
CSV_HEADER = (
    "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac,eth1_ip,netmask,eth1_gw,eth1_mac,"
    "lo_ip,vlan_id,svi_ip,netmask,vlan_ports,vlan_id,svi_ip,netmask,vlan_ports,bgp_asn,bgp_ports,"
    "bond_ports,bond_type,bond_mac,peerlink_ports,vrl,evpn_vrf,evpn_l3vni,evpn_l3vlan,dhcp_relay,"
    "evpn_l2vni,evpn_l2vlan,svi_ip,netmask,vlan_ports"
)
CSV_WIDTH = CSV_HEADER.count(",") + 1
PUBLIC_KEY = " ".join(("ssh-ed25519", "AAAAC3NzaC1lZDI1NTE5AAAAI" + "TESTKEYwt2epublic", "mgmt-server")) + "\n"
GLOBAL_YAML = """\
schema_version: 2
common:
  switch:
    system:
      dns:
        server:
        - 192.0.2.53
      ntp:
        server:
        - 192.0.2.123
      date-time:
        timezone: Etc/UTC
  mgmt:
    http:
      status: enabled
      port: 8088
      address: 198.51.100.200
switches:
  - eth:
      system: {}
servers:
  - ufm:
      version: "6.18.0-5"
      vip: "198.51.100.33"
      interfaces:
        alias:
          eth0: eno8303
        primary:
          ipmi:
            address: "198.51.100.29/24"
          eno8403: "192.0.2.1/30"
          ib0: "203.0.113.129/26"
        secondary:
          ipmi:
            address: "198.51.100.31/24"
          eno8403: "192.0.2.2/30"
          ib0: "203.0.113.130/26"
"""


def _csv_row(*cells: str) -> str:
    return ",".join(list(cells) + [""] * (CSV_WIDTH - len(cells)))


def _write_xlsx(path: Path, rows: list[list[str]]) -> None:
    ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
    body = "".join(
        f'<row r="{r}">'
        + "".join(
            f'<c r="{chr(65 + c)}{r}" t="inlineStr"><is><t>{escape(v)}</t></is></c>'
            for c, v in enumerate(cells)
        )
        + "</row>"
        for r, cells in enumerate(rows, 1)
    )
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(
            "xl/workbook.xml",
            f'<workbook xmlns="{ns}" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
            '<sheets><sheet name="P2P" sheetId="1" r:id="rId1"/></sheets></workbook>',
        )
        archive.writestr(
            "xl/_rels/workbook.xml.rels",
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="worksheet" Target="worksheets/sheet1.xml"/></Relationships>',
        )
        archive.writestr(
            "xl/worksheets/sheet1.xml",
            f'<worksheet xmlns="{ns}"><sheetData>{body}</sheetData></worksheet>',
        )


def _build_ufm_plan(extra_rows: list[str] = ()) -> object:
    base_rows = [
        _csv_row("oob-leaf115", "eth_jump", "NA", "192.0.2.115", "24", "192.0.2.254", "02:00:00:00:a1:15"),
        _csv_row("oob-leaf117", "eth_jump", "NA", "192.0.2.117", "24", "192.0.2.254", "02:00:00:00:a1:17"),
        _csv_row(f"ufm01.{DOMAIN}", "server_ufm", "NA", "198.51.100.30", "24", "198.51.100.254", "02:00:00:00:01:01"),
        _csv_row(f"ufm02.{DOMAIN}", "server_ufm", "NA", "198.51.100.32", "24", "198.51.100.254", "02:00:00:00:02:01"),
        *extra_rows,
    ]
    p2p_rows = [
        ["Name", "Port", "Name", "Port"],
        ["ufm01", "8303", "oob-leaf117", "17"],
        ["ufm02", "8303", "oob-leaf117", "18"],
        ["ufm01", "8403", "ufm02", "8403"],
        ["ufm01", "BMC", "oob-leaf115", "17"],
        ["ufm02", "BMC", "oob-leaf115", "18"],
    ]
    with tempfile.TemporaryDirectory(prefix="wt2e-ufm-plan-") as tmp:
        directory = Path(tmp)
        csv_text = CSV_HEADER + "\n" + "\n".join(base_rows) + "\n"
        (directory / "ib.csv").write_text(csv_text, encoding="utf-8")
        (directory / "02-devices_config.csv").write_text(csv_text, encoding="utf-8")
        (directory / "01-global.yaml").write_text(GLOBAL_YAML, encoding="utf-8")
        _write_xlsx(directory / "p2p.xlsx", p2p_rows)
        (directory / "publickey").mkdir()
        (directory / "publickey/mgmt-server.pub").write_text(PUBLIC_KEY, encoding="utf-8")
        plan = UFM.build_plan(directory)
        assert plan.errors == [], plan.errors
        return plan


class InitialSetupBug08SelectorWhitelistTests(unittest.TestCase):
    """BUG-08 #3: NVOS sw<N>p<M>(s<K>), acp<N>, and mgmt VRF selector disjointness proof."""

    def test_nvos_data_split_nvlink_and_mgmt_vrf_selectors_return_disjoint_empty_tuple(self) -> None:
        disjoint_ports = (
            "sw1p1",
            "sw32p2",
            "sw32p2s0",
            "sw64p1s3",
            "sw1p1-64",
            "sw32p2s0-3",
            "acp0",
            "acp1",
            "acp36",
            "acp1-2",
            "acp1-36",
            "mgmt",
            "lo",
            "fnm1",
            "swp1",
            "swp1s0",
            "swp1-48",
            "ibp1",
            "bond0",
            "vlan100",
            "eth2",
            "eth2-5",
        )
        for selector in disjoint_ports:
            with self.subTest(selector=selector):
                self.assertEqual((), INITIAL._management_selector_ports(selector))

    def test_reserved_and_uncertain_selectors_remain_guarded(self) -> None:
        self.assertEqual(("eth0",), INITIAL._management_selector_ports("eth0"))
        self.assertEqual(("eth1",), INITIAL._management_selector_ports("eth1"))
        self.assertEqual(("eth0", "eth1"), INITIAL._management_selector_ports("eth0-1"))

        uncertain_selectors = (
            "eth*",
            "swp*",
            "sw*",
            "sw1p*",
            "acp*",
            "mgmt*",
            "*",
            "eth",
            "eth0-2",
            "eth1-3",
            "eth5-2",
            "sw1p64-1",
            "sw32p2s3-0",
            "acp36-1",
            "xyz1",
            "ib0",
            "all",
        )
        for selector in uncertain_selectors:
            with self.subTest(selector=selector):
                self.assertIsNone(INITIAL._management_selector_ports(selector))

    def test_nvos_readback_with_sw1p1_split_acp_and_mgmt_passes_network_gates(self) -> None:
        device = INITIAL.Device(
            "EXAMPLE-IB01", "ib", "192.0.2.11", "192.0.2.11/24", "192.0.2.1",
            "02:00:00:00:00:11", "192.0.2.12/24", "192.0.2.1",
        )
        raw_nvos_readback = (
            "nv set interface mgmt type vrf\n"
            "nv set interface eth0 ip vrf mgmt\n"
            "nv set interface eth0 ipv4 address 192.0.2.11/24\n"
            "nv set interface eth1 ipv4 address 192.0.2.12/24\n"
            "nv set interface eth0-1 ipv4 gateway 192.0.2.1\n"
            "nv set interface eth0-1 type eth\n"
            "nv set interface eth0-1,fnm1,sw1p1,sw32p2s0,acp1,mgmt link state up\n"
            "nv set interface sw1p1-64 link state up\n"
            "nv set interface sw32p2s0-3 link state up\n"
            "nv set interface acp1-36 link state up\n"
            "nv set system hostname EXAMPLE-IB01\n"
        )
        self.assertIsNone(INITIAL._management_selector_location(raw_nvos_readback))
        expanded = INITIAL._split_comma_interface_lines(raw_nvos_readback)
        self.assertEqual([], INITIAL._management_network_commands(device, expanded))
        verified = INITIAL._verify_management_network_state(device, expanded)
        self.assertIsInstance(verified, INITIAL.DeviceState)
        self.assertTrue(INITIAL._management_ports_ready(expanded))

        for bad_selector in ("eth*", "swp*", "sw1p*", "acp*"):
            with self.subTest(bad_selector=bad_selector):
                unbounded = raw_nvos_readback + f"nv set interface eth0-1,{bad_selector} link state up\n"
                self.assertEqual((12, bad_selector, "link state"), INITIAL._management_selector_location(unbounded))
                split_unbounded = INITIAL._split_comma_interface_lines(unbounded)
                with self.assertRaises(INITIAL.SetupError):
                    INITIAL._management_network_commands(device, split_unbounded)
                with self.assertRaises(INITIAL.SetupError):
                    INITIAL._verify_management_network_state(device, split_unbounded)


class UfmReleaseQuoteStrippingTests(unittest.TestCase):
    """BUG-08 #4: surrounding single/double quotes and whitespace stripped in all 4 /etc/ufm-release sites."""

    TARGET_VERSION = "6.18.0-5"
    IMAGE_URL = "http://198.51.100.200:8088/image/ufm-appliance-6.18.0-5-omu.x86_64.tar"
    COMPLETE_LOG = (
        "20261217-08_00_00: UFM_OS_UPGRADE                       [STARTED   ]\n"
        "20261217-08_02_00: APPLIANCE-UPGRADE                    [PASSED    ]\n"
        "20261217-08_10_00: UFM-OS-UPGRADE                       [PASSED    ]\n"
        "20261217-08_18_00: UFM-OS-FIRSTBOOT                     [PASSED    ]\n"
    )

    def _run_remote_script(self, script: str, release_line: str) -> tuple[dict[str, str], list[str]]:
        with tempfile.TemporaryDirectory(prefix="wt2e-ufm-rel-") as tmp:
            root = Path(tmp)
            (root / "var/log").mkdir(parents=True)
            (root / "var/log/ufm_os_upgrade_26.07.24-9_status.log").write_text(
                self.COMPLETE_LOG, encoding="utf-8"
            )
            (root / "ufm-release").write_bytes(
                b'UFM_OS="26.07.24-9"\n' + release_line.encode("utf-8") + b"\n"
            )
            (root / "boot_id").write_text("wt2e-boot-id-after\n", encoding="utf-8")
            shim = root / "bin"
            shim.mkdir()
            (shim / "systemctl").write_text(
                "#!/bin/sh\n"
                'case "$1" in\n'
                "  is-active) echo inactive; exit 3;;\n"
                "  list-units) exit 0;;\n"
                "  *) exit 0;;\n"
                "esac\n",
                encoding="utf-8",
            )
            (shim / "wget").write_text(
                f'#!/bin/sh\necho "$*" >> {root}/wget.calls\nexit 4\n',
                encoding="utf-8",
            )
            (shim / "ping").write_text(
                '#!/bin/sh\ncase "$*" in *198.51.100.33*) exit 1;; *) exit 0;; esac\n',
                encoding="utf-8",
            )
            (shim / "arping").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            (shim / "ip").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            (shim / "ibstat").write_text(
                "#!/bin/sh\necho 'Physical state: LinkUp'\nexit 0\n",
                encoding="utf-8",
            )
            for name in ("systemctl", "wget", "ping", "arping", "ip", "ibstat"):
                (shim / name).chmod(0o755)

            rewritten = (
                script.replace(
                    "/var/log/ufm_os_upgrade_*_status.log",
                    f"{root}/var/log/ufm_os_upgrade_*_status.log",
                )
                .replace("/etc/ufm-release", f"{root}/ufm-release")
                .replace("/proc/sys/kernel/random/boot_id", f"{root}/boot_id")
                .replace("/root/", f"{root}/")
            )
            env = dict(os.environ, PATH=f"{shim}{os.pathsep}{os.environ.get('PATH', '')}")
            proc = subprocess.run(
                ["bash", "-c", rewritten],
                text=True,
                capture_output=True,
                env=env,
                timeout=30,
                check=False,
            )
            self.assertEqual(0, proc.returncode, proc.stderr)
            wget_calls = (
                (root / "wget.calls").read_text(encoding="utf-8").splitlines()
                if (root / "wget.calls").exists()
                else []
            )
            return UFM.parse_ufm_kv(proc.stdout), wget_calls

    def test_all_four_remote_scripts_strip_double_and_single_quotes_and_whitespace(self) -> None:
        poll_script = UFM.upgrade_status_script("20261217-07_59_59", "ufm-os-upgrade-1765958400")
        start_script = UFM.upgrade_start_script(self.TARGET_VERSION, self.IMAGE_URL)
        probe_script = UFM.upgrade_probe_script(self.IMAGE_URL)
        ha_script = UFM.ha_check_script("eno8303", "198.51.100.32", "eno8403", "192.0.2.2", "198.51.100.33")

        for script in (poll_script, start_script, probe_script, ha_script):
            self.assertEqual(0, subprocess.run(["bash", "-n"], input=script, text=True).returncode)

        release_spellings = (
            f'UFM_APPLIANCE="{self.TARGET_VERSION}"',
            f"UFM_APPLIANCE='{self.TARGET_VERSION}'",
            f'  UFM_APPLIANCE = "{self.TARGET_VERSION}"  \r',
            f"UFM_APPLIANCE={self.TARGET_VERSION}",
        )
        for release_line in release_spellings:
            with self.subTest(release_line=release_line):
                poll_facts, _ = self._run_remote_script(poll_script, release_line)
                self.assertEqual(self.TARGET_VERSION, poll_facts.get("appliance"))
                self.assertEqual("complete", poll_facts.get("block"))

                start_facts, start_wget = self._run_remote_script(start_script, release_line)
                self.assertEqual(self.TARGET_VERSION, start_facts.get("before"))
                self.assertEqual("already", start_facts.get("result"))
                self.assertEqual([], start_wget, "quoted matching version must exit at [ $before = version ]")

                probe_facts, _ = self._run_remote_script(probe_script, release_line)
                self.assertEqual(self.TARGET_VERSION, probe_facts.get("before"))
                self.assertEqual("complete", probe_facts.get("block"))

                ha_facts, _ = self._run_remote_script(ha_script, release_line)
                self.assertEqual(self.TARGET_VERSION, ha_facts.get("appliance"))
                self.assertEqual([], UFM.ha_problems(ha_facts, "ufm02", "198.51.100.33", self.TARGET_VERSION))

    def test_python_kv_and_wait_upgrade_finish_cleanly_on_quoted_release_values(self) -> None:
        for raw_val in ('"6.18.0-5"', "'6.18.0-5'", '  "6.18.0-5"  '):
            parsed = UFM.parse_ufm_kv(f"appliance={raw_val}\nbefore={raw_val}\nblock=complete\n")
            self.assertEqual("6.18.0-5", parsed["appliance"])
            self.assertEqual("6.18.0-5", parsed["before"])
            ready = {
                "ufm_enterprise": "inactive",
                "mgmt_peer": "yes",
                "ha_peer": "yes",
                "vip_arp": "free",
                "vip_ping": "no",
                "ib_linkup": "1",
                "appliance": raw_val,
            }
            self.assertEqual([], UFM.ha_problems(ready, "ufm02", "198.51.100.33", "6.18.0-5"))

        plan = _build_ufm_plan()
        node = plan.nodes[0]
        with tempfile.TemporaryDirectory(prefix="wt2e-wait-") as tmp:
            lines: list[str] = []
            session = UFM.Session(
                plan,
                UFM.Credentials("root", "", "", "cumulus"),
                5,
                Path(tmp),
                lines.append,
                lambda: "",
                upgrade_wait=(0, 1, 2),
                apply=True,
                confirm=None,
            )
            result = UFM.NodeResult(node.hostname, "primary")
            with mock.patch.object(
                session,
                "run_script",
                return_value='appliance="6.18.0-5"\nblock=complete\nfirstboot=PASSED\nboot_id=wt2e-new-boot\n',
            ) as mocked_run:
                session.wait_upgrade(
                    node, result, "6.18.0-5", "20261217-08_00_00", "ufm-os-upgrade-1", "wt2e-old-boot"
                )
            self.assertEqual(1, mocked_run.call_count)
            self.assertEqual("6.18.0-5", result.facts.get("upgrade_after"))


class Wp5FormatBringupCompressionTests(unittest.TestCase):
    """WP-5 FORMAT: R-002 compress() on Bringup summaries, R-003 round-trip, and red-line invariance."""

    @staticmethod
    def _assert_round_trip(compressed_csv: str, universe: list[str], expected: list[str]) -> None:
        selector = HR.parse_selector(compressed_csv)
        selected = HR.select(selector, universe)
        if selected != expected:
            raise AssertionError(f"round-trip mismatch: {compressed_csv!r} -> {selected!r} != {expected!r}")

    def test_ufm_ha_cluster_root_notes_spine_and_unreachable_jump_summaries_compress(self) -> None:
        # 1. ha_cluster_kind (strangers & missing) and ha_status_problems (offline)
        nodes = [
            UFM.UfmNode(f"ufm{i:02d}.{DOMAIN}", i, f"198.51.100.{30 + i}", f"198.51.100.{30 + i}/24",
                        "198.51.100.254", f"02:00:00:00:03:{i:02x}")
            for i in (1, 2, 3, 5)
        ]
        foreign_status = {
            "online": ["ufm07", "ufm08", "ufm09", "ufm12"],
            "offline": [],
            "nodes": 4,
            "drbd": {"VIRTUAL_IP": "198.51.100.33"},
        }
        kind, detail = UFM.ha_cluster_kind(foreign_status, nodes, "198.51.100.33")
        self.assertEqual("foreign", kind)
        self.assertIn("集群中有不在本次输入中的节点: ufm[07-09], ufm12", detail)
        self.assertIn(f"集群中没有: ufm[01-03].{DOMAIN}, ufm05.{DOMAIN}", detail)
        self._assert_round_trip(
            "ufm[07-09], ufm12",
            [f"ufm{i:02d}" for i in range(1, 15)],
            ["ufm07", "ufm08", "ufm09", "ufm12"],
        )
        self._assert_round_trip(
            f"ufm[01-03].{DOMAIN}, ufm05.{DOMAIN}",
            [f"ufm{i:02d}.{DOMAIN}" for i in range(1, 7)],
            [node.hostname for node in nodes],
        )

        offline_status = {
            "online": [],
            "offline": ["ufm01", "ufm02", "ufm03", "ufm05"],
            "masters": ["ufm01"],
            "slaves": [],
            "nodes": 4,
            "quorum": True,
            "resources": [{"name": "ufm-enterprise", "state": "Started", "node": "ufm01"}],
            "daemons": {"corosync": "active/enabled", "pacemaker": "active/enabled", "pcsd": "active/enabled"},
            "drbd": {
                "DRBD_CONNECTIVITY": "Connected",
                "DISK_STATE": "UpToDate",
                "PEER_DISK_STATE": "UpToDate",
                "VIRTUAL_IP": "198.51.100.33",
            },
        }
        problems = UFM.ha_status_problems(offline_status, nodes, "198.51.100.33", nodes[0])
        self.assertIn(f"不在线: ufm[01-03].{DOMAIN}, ufm05.{DOMAIN}", problems)

        # 2. Session.post_root: roots.unknown & found["extra"] alongside found["missing"]
        csv_switches = (
            [f"EW-Spine{i:03d}.{DOMAIN}" for i in range(1, 7)]
            + [f"ew-leaf{i:03d}.{DOMAIN}" for i in range(1, 4)]
            + [f"ib-pod-{pod}-sw01.{DOMAIN}" for pod in ("a", "b", "c", "e")]
        )
        roots = UFM.root_plan(csv_switches)
        self.assertEqual("spine", roots.kind)
        ibswitches_out = "".join(
            f'Switch  : 0x0200000000000{i:03x} ports 149 "MF0;EW-Spine{i:03d}.{DOMAIN}:Q3400_RA/U1" '
            f"enhanced port 0 lid {i} lmc 0\n"
            for i in (1, 2, 7, 8, 9, 11)
        )
        plan = _build_ufm_plan()
        with tempfile.TemporaryDirectory(prefix="wt2e-post-root-") as tmp:
            session = UFM.Session(
                plan, UFM.Credentials("root", "", "", "cumulus"), 5, Path(tmp), lambda _line: None, lambda: ""
            )
            holder = plan.nodes[0]
            mine = UFM.NodeResult(holder.hostname, "primary")
            session.post_root(
                holder, mine, {}, holder, {holder.hostname: mine},
                {"ibswitches": ibswitches_out}, roots, [], "", [],
            )
        notes = mine.facts["notes"]
        self.assertIn(
            "ib.csv 里认不出角色的主机名形状（不当 root）：ib-pod-[a-c]-sw{n}, ib-pod-e-sw{n}",
            notes,
        )
        self.assertIn(
            "ibswitches 里缺这些 root（未上线，或主机名还没生效）：EW-Spine[003-006]",
            notes,
        )
        self.assertIn(
            "ibswitches 里有 ib.csv 没有、但符合 root 规则的：EW-Spine[007-009], EW-Spine011",
            notes,
        )
        self._assert_round_trip(
            "EW-Spine[007-009], EW-Spine011",
            [f"EW-Spine{i:03d}" for i in range(1, 13)],
            ["EW-Spine007", "EW-Spine008", "EW-Spine009", "EW-Spine011"],
        )

        # 3. summarize: unreachable jump list compressed and round-trips cleanly
        jump_route = {
            "path": "jump", "reason": "JUMP_LINK", "jump": "oob-leaf117",
            "port": "swp17", "same_subnet": None, "skip": "",
        }
        unreachable_results = [
            UFM.NodeResult(f"ufm{i:02d}.{DOMAIN}", "primary", status="JUMP_UNREACHABLE",
                           detail="跳板 oob-leaf117 连不上", login_route=jump_route)
            for i in (1, 2, 3, 5)
        ]
        printed: list[str] = []
        with tempfile.TemporaryDirectory(prefix="wt2e-sum-") as tmp:
            rc = UFM.summarize(UFM.parse_args(["check"]), unreachable_results, Path(tmp), printed.append)
        self.assertEqual(1, rc)
        self.assertIn("跳板不可达: oob-leaf117（ufm[01-03], ufm05）", "\n".join(printed))
        self._assert_round_trip(
            "ufm[01-03], ufm05",
            [f"ufm{i:02d}.{DOMAIN}" for i in range(1, 8)],
            [f"ufm{i:02d}.{DOMAIN}" for i in (1, 2, 3, 5)],
        )

        # 4. print_plan(:970) per-device "(login_ip)" mapping stays uncompressed while Spine pure summary compresses
        spine_rows = [
            _csv_row(f"oob-spine{i:02d}", "eth_jump", "NA", f"192.0.2.{200 + i}", "24", "192.0.2.254",
                     f"02:00:00:00:b0:{i:02x}")
            for i in (1, 2, 3, 5)
        ]
        plan_with_spines = _build_ufm_plan(spine_rows)
        spines = UFM.select_spine_inventory(plan_with_spines)
        plan_lines: list[str] = []
        UFM.print_plan(plan_with_spines, plan_lines.append)
        self.assertIn(
            "Spine 库存: oob-spine01 (192.0.2.201), oob-spine02 (192.0.2.202), "
            "oob-spine03 (192.0.2.203), oob-spine05 (192.0.2.205)",
            "\n".join(plan_lines),
        )
        self.assertEqual(
            "Spine 库存（仅在 Leaf 的 SVI 缺失或无 IPv4 时经 LLDP 选用）: oob-spine[01-03], oob-spine05",
            UFM.spine_inventory_summary_line(spines),
        )
        self.assertEqual(
            "Spine 库存（仅在 Leaf 的 SVI 缺失或无 IPv4 时经 LLDP 选用）: 无",
            UFM.spine_inventory_summary_line([]),
        )

    def test_ufm_root_grade_plain_list_redline_preserved(self) -> None:
        check = {
            "bad": ["ew-spine001", "ew-spine002"],
            "false_roots": ["ew-leaf001", "ew-leaf002"],
            "online": ["ew-spine001"],
            "unknown": ["ib-node001", "ib-node002"],
            "extra": ["ew-spine007", "ew-spine008"],
            "missing": ["ew-spine003", "ew-spine004", "ew-spine005"],
        }
        hard, pending, hints = UFM.root_grade(check, fresh=True, load_seen=True, after_failover=True)
        self.assertIn("这些 root 未上线，无法核对: ew-spine003, ew-spine004, ew-spine005", pending)
        self.assertIn("主机名未生效，不会被当成 root: ib-node001, ib-node002", pending)
        self.assertIn("有 ib.csv 没有、但符合 root 规则的交换机: ew-spine007, ew-spine008", hints)
        self.assertIn("在线 root 有 ASIC 不是 rank 0: ew-spine001, ew-spine002", hard)
        self.assertNotIn("hostname_ranges", UFM.ROOT_SCRIPT_SHARED)

    def test_initial_setup_candidate_match_compresses_and_preserves_leaf_modes_and_redlines(self) -> None:
        # Multi-match candidate list in local_ethernet_keys (e.g. local short name oob-leaf01 matches
        # multiple domain-qualified switches oob-leaf01.pod1..pod3.example.test, pod5)
        targets = []
        for idx in (1, 2, 3, 5):
            ib = INITIAL.Device(
                f"ib-leaf{idx:03d}.{DOMAIN}", "ib", f"203.0.113.{10 + idx}", f"203.0.113.{10 + idx}/24",
                "203.0.113.1", f"02:00:00:00:04:{idx:02x}", "", "",
            )
            eth = INITIAL.Device(
                f"oob-leaf01.pod{idx}.example.test", "eth_jump", f"192.0.2.{20 + idx}",
                f"192.0.2.{20 + idx}/24", "192.0.2.1", "", "", "",
            )
            targets.append(INITIAL.Target(ib, eth, f"swp{idx}", "eth0"))

        expected_compressed = "oob-leaf01.pod[1-3].example.test, oob-leaf01.pod5.example.test"
        with mock.patch.object(INITIAL.socket, "gethostname", return_value="oob-leaf01"), \
             mock.patch.object(INITIAL.socket, "getfqdn", return_value="oob-leaf01.local.invalid"):
            with self.assertRaises(INITIAL.SetupError) as caught:
                INITIAL.local_ethernet_keys(targets, "auto", "")
        self.assertEqual(
            f"local hostname matches multiple Ethernet devices: {expected_compressed}",
            str(caught.exception),
        )
        self._assert_round_trip(
            expected_compressed,
            [f"oob-leaf01.pod{i}.example.test" for i in range(1, 7)],
            [f"oob-leaf01.pod{i}.example.test" for i in (1, 2, 3, 5)],
        )

        # Standalone single-file copy without tools/ and 3-file OOB Leaf layout both compress identically
        sample_names = [
            "ew-leaf001", "ew-leaf002", "ew-leaf003", "ew-leaf009", "ew-leaf010", "ew-leaf011",
            "ib-poda", "ib-podb", "ib-podd",
        ]
        expected_lines = HR.compress(sample_names)
        self.assertEqual(["ew-leaf[001-003]", "ew-leaf[009-011]", "ib-pod[a-b]", "ib-podd"], expected_lines)

        with tempfile.TemporaryDirectory(prefix="wt2e-leaf-") as raw_dir:
            base = Path(raw_dir).resolve()
            for mode_name, with_tools in (("leaf_3file", True), ("standalone_no_tools", False)):
                with self.subTest(mode=mode_name), ExitStack() as stack:
                    mode_dir = base / mode_name
                    mode_dir.mkdir(parents=True)
                    copied_script = mode_dir / "initial-setup.py"
                    shutil.copyfile(INITIAL_PATH, copied_script)
                    if with_tools:
                        (mode_dir / "tools").mkdir()
                        for mod in ("device_identity", "hostname_ranges", "login_path"):
                            shutil.copyfile(ROOT / "tools" / f"{mod}.py", mode_dir / "tools" / f"{mod}.py")
                    stack.enter_context(mock.patch.dict(sys.modules))
                    for key in list(sys.modules):
                        if key == "tools" or key.startswith("tools."):
                            del sys.modules[key]
                    clean_path = [
                        entry for entry in sys.path
                        if Path(entry or ".").resolve() not in {ROOT, ROOT / "tools"}
                    ]
                    stack.enter_context(mock.patch.object(sys, "path", [str(mode_dir), *clean_path]))
                    loaded = load_script(f"wt2e_{mode_name}", copied_script)
                    if not with_tools:
                        with self.assertRaises(loaded.SetupError):
                            loaded._import_tools("tools.hostname_ranges")
                    self.assertEqual(expected_lines, loaded._compress_hostnames(sample_names))

        # Red lines: Q-168 3-module limit, _REPOSITORY_REVISION, ATTENTION REQUIRED per-device rows
        self.assertEqual(3, len(INITIAL._H4_REPOSITORY_TOOLS))
        self.assertEqual("http-v3.1.22", INITIAL._REPOSITORY_REVISION)
        records = {
            f"ib-sw{i:02d}": {
                "hostname": f"ib-sw{i:02d}",
                "oob": "oob-leaf01",
                "port": f"swp{i}",
                "outcome": "SKIPPED_LINK_DOWN",
                "category": "SKIPPED_LINK_DOWN",
                "failed_stage": "preflight",
                "reason": "OOB port link is DOWN",
            }
            for i in (1, 2, 3)
        }
        buf = io.StringIO()
        summary_args = type("Args", (), {"apply": False, "report": str(INITIAL_PATH), "config_mode": "patch"})()
        summary_targets = [
            INITIAL.Target(
                INITIAL.Device(f"ib-sw{i:02d}", "ib", f"203.0.113.{i}", f"203.0.113.{i}/24",
                               "203.0.113.254", f"02:00:00:00:05:{i:02x}", "", ""),
                INITIAL.Device("oob-leaf01", "eth_jump", "192.0.2.10", "192.0.2.10/24",
                               "192.0.2.254", "", "", ""),
                f"swp{i}",
                "eth0",
            )
            for i in (1, 2, 3)
        ]
        with mock.patch.object(INITIAL, "log", side_effect=lambda msg="": buf.write(str(msg) + "\n")), \
             mock.patch.object(INITIAL, "REPORT_HANDLE", None), \
             mock.patch.object(INITIAL, "_CONSOLE_VERBOSE", False):
            INITIAL.print_initial_setup_summary(
                "wt2e-public", summary_args, summary_targets, 3, {}, records, [], 1
            )
        rendered = buf.getvalue()
        for i in (1, 2, 3):
            self.assertIn(f"      ib-sw{i:02d} | oob-leaf01:swp{i} | stage=preflight", rendered)


if __name__ == "__main__":
    unittest.main()
