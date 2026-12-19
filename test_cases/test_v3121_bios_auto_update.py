"""Direct and workflow tests for v3.1.21 REQ-BIOS-AUTO (including FB6 W1 & W2), BUG-10 Python core, and R21-3."""
from __future__ import annotations

import hashlib
import io
import json
import os
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
TOOLS_DIR = REPO_ROOT / "tools"
TEST_DIR = REPO_ROOT / "test_cases"
for _p in (REPO_ROOT, TOOLS_DIR, TEST_DIR):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

try:
    import paramiko as _paramiko_probe  # noqa: F401
except ModuleNotFoundError:
    _py_tag = f"python{sys.version_info.major}.{sys.version_info.minor}"
    for _venv_candidate in ("~/.venvs/http/ibsw-upgrade", "~/.venv-upgrade"):
        _site = Path(os.path.expanduser(_venv_candidate)) / "lib" / _py_tag / "site-packages"
        if _site.is_dir() and str(_site) not in sys.path:
            sys.path.append(str(_site))
            break

import fleet_probe as probe  # noqa: E402
import fleet_ssh as ssh  # noqa: E402
import ibsw_device  # noqa: E402
import ibsw_upgrade_component as comp  # noqa: E402
import ibsw_upgrade_contract as contract  # noqa: E402
import ibsw_upgrade_executor as executor  # noqa: E402
import ibsw_upgrade_observer as observer  # noqa: E402
import ibsw_upgrade_schedule as schedule  # noqa: E402
from ibsw_switch_sim import LocalSwitch, SimFleet  # noqa: E402
from test_ibsw_device import SENTINEL  # noqa: E402
from test_ibsw_workflow import FAST, HEADER, load_entry  # noqa: E402


def _global_doc(bios_block: dict, *, http_root: str = "/srv/http", package_dir: str = "/srv/http/images") -> dict:
    return {
        "schema_version": 2,
        "common": {
            "mgmt": {
                "http": {
                    "status": "enabled",
                    "address": "192.0.2.10",
                    "port": 8088,
                    "http_root": http_root,
                }
            }
        },
        "switches": [
            {
                "ib": {
                    "version": "25.02.8008",
                    "upgrade": {
                        "package_dir": package_dir,
                        "packages": {
                            "os": {
                                "sub_dir": "image",
                                "files": [
                                    {"file": "nvos-amd64-25.02.7002.bin", "version": "25.02.7002"},
                                    {"file": "nvos-amd64-25.02.8008.bin", "version": "25.02.8008"},
                                ],
                            },
                            "bios": bios_block,
                        },
                    },
                }
            }
        ],
    }


def _fw_record(table_text: str):
    return contract.record_readonly_query(
        ("nv", "show", "platform", "firmware"),
        table_text.encode("ascii"),
        b"",
        0,
    )


def _os_record(version: str = "25.02.8008"):
    text = (
        "operational\n"
        "-----------  --------------------\n"
        "kernel       6.1.0\n"
        "build-date   2026-01-01\n"
        f"image        nvos-{version}\n"
        "onie         2025.02\n"
    )
    return contract.record_readonly_query(
        ("nv", "show", "system", "version"),
        text.encode("ascii"),
        b"",
        0,
    )


_BIOS_AUTO_NV_STUB = """
import os, re, sys
state = os.environ["FAKE_STATE"]
def read(name):
    try:
        return open(os.path.join(state, name)).read()
    except FileNotFoundError:
        return ""
def write(name, text):
    open(os.path.join(state, name), "w").write(text)
def append(name, text):
    with open(os.path.join(state, name), "a") as fh:
        fh.write(text)

args = sys.argv[1:]
if args == ["show", "system", "version"]:
    print("                operational\\n--------------  -----------\\nkernel          5.10.0-nvos\\n"
          "build-date      2026-01-01\\nimage           nvos-%s\\nonie            2023.05" % read("version").strip())
elif args == ["show", "platform", "firmware"]:
    failures = read("firmware_fail").strip()
    if failures and int(failures) > 0:
        write("firmware_fail", str(int(failures) - 1))
        sys.stderr.write("Error: platform firmware query failed\\n")
        sys.exit(1)
    row = "%-7s%-24s%-13s%s"
    print(row % ("Name", "Actual FW", "Part Number", "FW Source"))
    print(row % ("-----", "----------------------", "-----------", "---------"))
    print(row % ("BIOS", read("bios").strip() or "0ACQF_06.01.003", "N/A", "default"))
    if read("bmc").strip():
        print(row % ("BMC", read("bmc").strip(), "N/A", "default"))
    if read("cpld").strip():
        print(row % ("CPLD1", read("cpld").strip(), "N/A", "default"))
    if read("ssd").strip():
        print(row % ("SSD", read("ssd").strip(), "N/A", "default"))
elif args == ["show", "system", "health"]:
    sys.stdout.write(read("health"))
elif args == ["show", "system", "image"]:
    if read("image_query_fail").strip() == "1":
        sys.stderr.write("Error: system image query failed\\n")
        sys.exit(1)
    img = read("system_image")
    if img:
        sys.stdout.write(img)
    else:
        print("Partition  Version          Status\\n"
              "---------  ---------------  ------------\\n"
              "1          nvos-25.02.8008  current next")
elif args == ["action", "uninstall", "system", "image", "force"]:
    append("nv_actions", "uninstall_system_image\\n")
    write("system_image",
          "Partition  Version          Status\\n"
          "---------  ---------------  ------------\\n"
          "1          nvos-25.02.8008  current next\\n"
          "2          empty            none\\n")
    print("Action succeeded")
elif args == ["set", "platform", "firmware", "BIOS", "auto-update", "enabled"]:
    append("nv_actions", "set_bios_auto_update_enabled\\n")
    pending = read("pending")
    line = "nv set platform firmware BIOS auto-update enabled\\n"
    if line not in pending:
        write("pending", pending + line)
elif args[:2] == ["config", "show"]:
    sys.stdout.write(read("config"))
elif args[:2] == ["config", "diff"]:
    sys.stdout.write(read("pending"))
elif args[:2] == ["config", "patch"]:
    write("pending", open(args[2]).read())
elif args[:2] == ["config", "apply"]:
    cfg = read("config")
    pend = read("pending")
    if "nv set platform firmware BIOS auto-update enabled" in pend:
        cfg = "\\n".join(
            ln for ln in cfg.splitlines()
            if ln.strip() != "nv set platform firmware BIOS auto-update disabled"
        )
        if cfg and not cfg.endswith("\\n"):
            cfg += "\\n"
    for ln in pend.splitlines():
        if ln.strip() and (ln + "\\n") not in cfg:
            cfg += ln + "\\n"
    write("config", cfg)
    write("pending", "")
elif args[:2] == ["config", "save"]:
    append("nv_actions", "config_save\\n")
elif args == ["action", "reboot", "system"]:
    append("nv_actions", "reboot_system\\n")
    if read("bios_auto_offer").strip():
        write("bios_target", read("bios_auto_offer").strip())
    if read("post_auto_health").strip():
        write("health", read("post_auto_health"))
    write("install_target", read("version").strip())
    print("Rebooting system")
elif args[:4] == ["action", "fetch", "system", "image"]:
    path = args[4][len("file://"):]
    if not os.path.isfile(path):
        sys.exit(1)
    append("fetched", os.path.basename(path) + "\\n")
    print("Action succeeded")
elif args[:4] == ["action", "install", "system", "image"]:
    version = re.fullmatch(r"nvos-amd64-([0-9.]+)\\.bin", args[5])[1]
    write("install_target", version)
    print("Action succeeded")
elif args[:4] == ["action", "fetch", "platform", "firmware"]:
    path = args[5][len("file://"):]
    if not os.path.isfile(path):
        sys.exit(1)
    append("nv_actions", "fetch_bios_file:" + os.path.basename(path) + "\\n")
    print("Action succeeded")
elif args[:4] == ["action", "install", "platform", "firmware"]:
    append("nv_actions", "install_bios_file:" + args[6] + "\\n")
    if args[4] == "BIOS" and read("bios_file_offer").strip():
        write("bios_target", read("bios_file_offer").strip())
        write("install_target", read("version").strip())
    print("Action succeeded")
else:
    sys.stderr.write("unexpected nv command: " + " ".join(args) + "\\n")
    sys.exit(2)
"""


class BiosWorkflowWorld:
    """Real upgrade.py -> IbEngine -> IbFamily -> LiveOps -> check/component/runner scripts on simulated switches."""

    def __init__(self, test: unittest.TestCase, switches: list[tuple[str, str]], bios_yaml_lines: list[str]):
        if not os.environ.get("HTTP_TEST_OWNED_ROOT"):
            owned_tmp = tempfile.TemporaryDirectory(prefix="http-owned-bios-auto-")
            test.addCleanup(owned_tmp.cleanup)
            owned_path = Path(owned_tmp.name).resolve()
            owned_path.chmod(0o700)
            env_patch = mock.patch.dict(os.environ, {"HTTP_TEST_OWNED_ROOT": str(owned_path)})
            env_patch.start()
            test.addCleanup(env_patch.stop)
        tmp = tempfile.TemporaryDirectory(prefix="bios-auto-wf-")
        test.addCleanup(tmp.cleanup)
        self.base = base = Path(tmp.name).resolve()
        self.http = base / "http"
        (self.http / "image").mkdir(parents=True, exist_ok=True)
        (self.http / "firmware").mkdir(parents=True, exist_ok=True)
        for ver in ("25.02.7002", "25.02.8008"):
            (self.http / "image" / f"nvos-amd64-{ver}.bin").write_bytes(f"image {ver}\n".encode() * 32)
        (self.http / "firmware" / "0ACQF.cab").write_bytes(b"0ACQF-bios-package-payload" * 16)

        self.project = base / "project"
        self.project.mkdir()
        bios_indented = "\n".join("          " + line for line in bios_yaml_lines)
        global_text = (
            f"schema_version: 2\n"
            f"common:\n"
            f"  mgmt:\n"
            f"    http:\n"
            f"      status: enabled\n"
            f"      address: 192.0.2.10\n"
            f"      port: 8088\n"
            f"      http_root: {self.http}\n"
            f"switches:\n"
            f"- ib:\n"
            f"    version: '25.02.8008'\n"
            f"    upgrade:\n"
            f"      package_dir: {self.http}\n"
            f"      packages:\n"
            f"        os:\n"
            f"          sub_dir: image\n"
            f"          files:\n"
            f"          - file: nvos-amd64-25.02.7002.bin\n"
            f"          - file: nvos-amd64-25.02.8008.bin\n"
            f"        bios:\n"
            f"{bios_indented}\n"
        )
        (self.project / "01-global.yaml").write_text(global_text, encoding="utf-8")

        self.key = ssh._sdk().ECDSAKey.generate()
        keydir = base / "keys"
        keydir.mkdir(mode=0o700)
        self.private, self.public = keydir / "id_mgmt", keydir / "id_mgmt.pub"
        self.key.write_private_key_file(str(self.private))
        self.private.chmod(0o600)
        self.public.write_text(f"{self.key.get_name()} {self.key.get_base64()} mgmt\n", encoding="utf-8")

        rows, self.switches, pins, p2p = [HEADER], {}, "", "a-node,a-port,z-node,z-port\n"
        for index, (name, os_ver) in enumerate(switches, 1):
            address, mac = f"192.0.2.{70 + index}", f"02:00:00:00:00:{70 + index:02x}"
            rows.append(",".join([name, "ib", "nvos", address, "24", "192.0.2.1", mac] + ["na"] * 12))
            sw = LocalSwitch(base / "switches", name, address, mac, os_ver, password=SENTINEL)
            nv_path = sw.bin / "nv"
            nv_path.write_text("#!" + sys.executable + "\n" + textwrap.dedent(_BIOS_AUTO_NV_STUB), encoding="utf-8")
            nv_path.chmod(0o755)
            (sw.state / "config").write_text(
                f"nv set system hostname {name}\n"
                f"nv set system ntp server 192.0.2.123\n"
                f"nv set platform firmware BIOS auto-update disabled\n",
                encoding="utf-8",
            )
            self.switches[name] = sw
            p2p += f"{name},eth0,oob-leaf01,swp{index}\n"

        self.fleet = SimFleet(list(self.switches.values()), self.http, self.key.get_base64())
        for name, sw in self.switches.items():
            host_key = self.fleet.host_key(name)
            pins += f"{sw.address} {host_key.get_name()} {host_key.get_base64()}\n"
        (self.project / "02-devices_config.csv").write_text("\n".join(rows) + "\n", encoding="utf-8")
        (base / "p2p.csv").write_text(p2p, encoding="utf-8")
        self.home = base / "home"
        (self.home / ".ssh").mkdir(parents=True, exist_ok=True)
        self.known_hosts = self.home / ".ssh" / "known_hosts"
        self.known_hosts.write_text(pins, encoding="utf-8")
        self.routes = {sw.address: ("eth0", "192.0.2.10") for sw in self.switches.values()}

    def ip(self, argv):
        if argv[:3] == ["ip", "route", "get"]:
            device, src = self.routes[argv[3]]
            return f"{argv[3]} dev {device} src {src} uid 0\n    cache\n"
        if argv[:4] == ["ip", "-o", "addr", "show"]:
            return "2: eth0    inet 192.0.2.10/24 scope global eth0\n"
        raise OSError("unexpected command " + " ".join(argv))

    def ops_factory(self, **kwargs):
        return ibsw_device.LiveOps(
            **kwargs,
            connector=self.fleet.pinned_connector(kwargs["credentials"], kwargs["pins"]),
            ping_run=self.fleet.ping_run,
            tcp_probe=self.fleet.tcp,
            dir_for=self.fleet.dir_for,
        )

    def run(self, *extra):
        out = io.StringIO()
        argv = [
            "--project", str(self.project),
            "--p2p", str(self.base / "p2p.csv"),
            "--identity", str(self.private),
            "--management-public-key", str(self.public),
            "--known-hosts", str(self.known_hosts),
            "--server-link", "1G",
            "--progress-seconds", "1",
            *extra,
        ]
        code = load_entry().run(
            argv,
            out=out,
            password_reader=lambda _prompt: SENTINEL,
            ops_factory=self.ops_factory,
            link_run=self.ip,
            timings=FAST,
        )
        return code, out.getvalue()

    def latest_run(self) -> Path:
        logs = self.project / "99-output-ib_nvl/bringup/xdr-upgrade-logs"
        return sorted(path for path in logs.iterdir() if path.is_dir())[-1]

    def actions(self, name: str) -> list[str]:
        path = self.switches[name].state / "nv_actions"
        return path.read_text(encoding="utf-8").splitlines() if path.exists() else []


class TestReqBiosAutoDirect(unittest.TestCase):
    DEVICE = contract.InventoryDevice("sw01", "192.0.2.5", "02:00:00:00:00:05")

    def test_three_bios_policy_combinations_via_normalize_upgrade(self):
        # 1) auto_update only (no package file)
        p1 = contract.normalize_upgrade(
            _global_doc({"auto_update": True, "version": "0ACQF_06.01.009"}),
            selected=("bios",),
            method="scp",
        )
        self.assertTrue(p1.bios_auto_update)
        self.assertEqual(p1.bios_target_version, "0ACQF_06.01.009")
        self.assertEqual(p1.effective_bios_version, "0ACQF_06.01.009")
        self.assertIsNone(p1.bios)
        self.assertEqual(schedule.declared_step_key(p1, "bios", 0), "bios_auto")
        self.assertEqual(schedule.declared_step_key(p1, "bios_auto", 0), "bios_auto")
        with self.assertRaises(ValueError):
            schedule.declared_step_key(p1, "bios", 1)
        self.assertEqual(executor._component_package_snapshot(p1, "bios", 0), ())

        # 2) file only (auto_update omitted or False)
        p2 = contract.normalize_upgrade(
            _global_doc({"sub_dir": "firmware", "file": "0ACQF.cab", "version": "0ACQF_06.01.009"}),
            selected=("bios",),
            method="http",
        )
        self.assertFalse(p2.bios_auto_update)
        self.assertEqual(p2.effective_bios_version, "0ACQF_06.01.009")
        self.assertIsNotNone(p2.bios)
        self.assertEqual(p2.bios.file, "0ACQF.cab")
        self.assertEqual(p2.bios.url, "http://192.0.2.10:8088/images/firmware/0ACQF.cab")
        self.assertEqual(schedule.declared_step_key(p2, "bios", 0), "bios")
        with self.assertRaises(ValueError):
            schedule.declared_step_key(p2, "bios_auto", 0)
        with self.assertRaises(ValueError):
            schedule.declared_step_key(p2, "bios", 1)

        # 3) auto_update + file fallback
        p3 = contract.normalize_upgrade(
            _global_doc({"auto_update": True, "sub_dir": "firmware", "file": "0ACQF.cab", "version": "0ACQF_06.01.009"}),
            selected=("bios",),
            method="http",
        )
        self.assertTrue(p3.bios_auto_update)
        self.assertEqual(p3.effective_bios_version, "0ACQF_06.01.009")
        self.assertIsNotNone(p3.bios)
        self.assertEqual(p3.bios.file, "0ACQF.cab")
        self.assertEqual(schedule.declared_step_key(p3, "bios", 0), "bios_auto")
        self.assertEqual(schedule.declared_step_key(p3, "bios", 1), "bios")
        with self.assertRaises(ValueError):
            schedule.declared_step_key(p3, "bios", 2)
        self.assertEqual(executor._component_package_snapshot(p3, "bios", 0), ())

    def test_w2_step_rendering_for_all_three_combinations(self):
        # 1) Package-less auto_update=True without file: render_declared_step & render_bios_step never touch None.version
        p1 = contract.normalize_upgrade(
            _global_doc({"auto_update": True, "version": "0ACQF_06.01.009"}),
            selected=("bios",),
            method="local",
        )
        declared_auto = comp.render_declared_step(
            p1, self.DEVICE, component="bios", package_index=0, run_id="r1", method="local"
        )
        self.assertEqual(declared_auto.target_version, "0ACQF_06.01.009")
        self.assertIn("IBSW_COMPONENT=bios_auto\n", declared_auto.script)
        self.assertIn("IBSW_UNINSTALL_NONRUNNING_IMAGE=false\n", declared_auto.script)
        self.assertIn("nv set platform firmware BIOS auto-update enabled", declared_auto.script)
        self.assertIn("nv action reboot system", declared_auto.script)
        self.assertNotIn("nv action install platform firmware BIOS", declared_auto.script)

        declared_uninstall = comp.render_declared_step(
            p1, self.DEVICE, component="bios_auto", package_index=0, run_id="r1",
            method="local", uninstall_nonrunning_image=True,
        )
        self.assertIn("IBSW_UNINSTALL_NONRUNNING_IMAGE=true\n", declared_uninstall.script)
        self.assertIn("nv action uninstall system image force", declared_uninstall.script)

        on_demand_auto = comp.render_bios_step(
            p1, self.DEVICE, run_id="r1", current_bios="0ACQF_06.01.003", method="local"
        )
        self.assertIsNotNone(on_demand_auto)
        self.assertIn("IBSW_COMPONENT=bios_auto\n", on_demand_auto.script)
        self.assertIsNone(
            comp.render_bios_step(p1, self.DEVICE, run_id="r1", current_bios="0ACQF_06.01.009", method="local")
        )
        self.assertIsNone(
            comp.render_bios_step(
                p1, self.DEVICE, run_id="r1", current_bios="0ACQF_06.01.006", method="local", auto_attempted=True
            )
        )

        step_v2_p1 = ibsw_device.render_step(
            p1, self.DEVICE, component="bios", package_index=0, run_id="r1", switch_dir="/home/admin"
        )
        self.assertEqual((step_v2_p1.component, step_v2_p1.stage, step_v2_p1.target_version),
                         ("bios", "bios_auto", "0ACQF_06.01.009"))
        runner_bytes = executor._owned_runner_bytes(
            {
                "run_id": "r1",
                "node": {"hostname": "sw01"},
                "component": "bios",
                "stage": "bios_auto",
                "script_sha256": hashlib.sha256(step_v2_p1.script).hexdigest(),
            },
            "/home/admin/.ibsw-r1-sw01-bios_auto-" + "a" * 32 + "/step.sh",
        )
        self.assertIn(b"IBSW_STAGE=bios_auto\n", runner_bytes)

        # 2) File only (auto_update=False)
        p2 = contract.normalize_upgrade(
            _global_doc({"sub_dir": "firmware", "file": "0ACQF.cab", "version": "0ACQF_06.01.009"}),
            selected=("bios",),
            method="http",
        )
        file_only = comp.render_bios_step(
            p2, self.DEVICE, run_id="r1", current_bios="0ACQF_06.01.003", method="http"
        )
        self.assertIsNotNone(file_only)
        self.assertIn("IBSW_COMPONENT=bios\n", file_only.script)
        self.assertIn("IBSW_PACKAGE_FILE=0ACQF.cab\n", file_only.script)
        self.assertIn("nv action install platform firmware BIOS", file_only.script)
        self.assertNotIn("auto-update enabled", file_only.script)

        # 3) auto_update=True + file: MUST render bios_auto first, and file ONLY after auto_attempted with BIOS < target
        p3 = contract.normalize_upgrade(
            _global_doc({"auto_update": True, "sub_dir": "firmware", "file": "0ACQF.cab", "version": "0ACQF_06.01.009"}),
            selected=("bios",),
            method="http",
        )
        first_step = comp.render_bios_step(
            p3, self.DEVICE, run_id="r1", current_bios="0ACQF_06.01.003", method="local"
        )
        self.assertIsNotNone(first_step)
        self.assertIn("IBSW_COMPONENT=bios_auto\n", first_step.script)
        self.assertNotIn("0ACQF.cab", first_step.script)

        # Post-reboot BIOS >= target -> no fallback step
        self.assertIsNone(
            comp.render_bios_step(
                p3, self.DEVICE, run_id="r1", current_bios="0ACQF_06.01.009", method="http", auto_attempted=True
            )
        )
        self.assertIsNone(
            comp.render_bios_step(
                p3, self.DEVICE, run_id="r1", current_bios="0ACQF_06.01.011", method="http", auto_attempted=True
            )
        )
        # Post-reboot BIOS still < target -> file-based fallback step
        fallback_step = comp.render_bios_step(
            p3, self.DEVICE, run_id="r1", current_bios="0ACQF_06.01.006", method="http", auto_attempted=True
        )
        self.assertIsNotNone(fallback_step)
        self.assertIn("IBSW_COMPONENT=bios\n", fallback_step.script)
        self.assertIn("IBSW_PACKAGE_FILE=0ACQF.cab\n", fallback_step.script)
        self.assertIn("nv action install platform firmware BIOS", fallback_step.script)

        # Declared step index 0 vs index 1 on p3
        p3_s0 = ibsw_device.render_step(p3, self.DEVICE, component="bios", package_index=0, run_id="r1", switch_dir="/home/admin")
        p3_s1 = ibsw_device.render_step(p3, self.DEVICE, component="bios", package_index=1, run_id="r1", switch_dir="/home/admin")
        self.assertEqual(p3_s0.stage, "bios_auto")
        self.assertIn(b"IBSW_COMPONENT=bios_auto\n", p3_s0.script)
        self.assertEqual(p3_s1.stage, "bios")
        self.assertIn(b"IBSW_COMPONENT=bios\n", p3_s1.script)
        self.assertIn(b"IBSW_PACKAGE_FILE=0ACQF.cab\n", p3_s1.script)

    def test_bios_up_to_date_short_circuits_even_with_bmc(self):
        policy = contract.normalize_upgrade(
            _global_doc({"auto_update": True, "version": "0ACQF_06.01.008"}),
            selected=("bios",),
            method="scp",
        )
        fw = (
            "Name  Actual FW        Part Number  FW Source\n"
            "----  ---------------  -----------  ---------\n"
            "BIOS  0ACQF_06.01.009  N/A          default\n"
            "BMC   1.2.3            N/A          default\n"
        )
        facts = SimpleNamespace(os_version="25.02.8008", firmware_record=_fw_record(fw))
        plan = ibsw_device.plan_device(policy, ("bios",), facts)
        self.assertFalse(plan.bios)
        self.assertEqual(plan.issues, ())
        bios_row = [r for r in plan.rows if r["component"] == "bios"][0]
        self.assertEqual(bios_row["action"], "AT_TARGET_NO_FLASH")

    def test_bios_auto_update_rejects_bmc_when_upgrade_needed(self):
        policy = contract.normalize_upgrade(
            _global_doc({"auto_update": True, "version": "0ACQF_06.01.009"}),
            selected=("bios",),
            method="scp",
        )
        fw = (
            "Name  Actual FW        Part Number  FW Source\n"
            "----  ---------------  -----------  ---------\n"
            "BIOS  0ACQF_06.01.003  N/A          default\n"
            "BMC   1.2.3            N/A          default\n"
        )
        facts = SimpleNamespace(os_version="25.02.8008", firmware_record=_fw_record(fw))
        plan = ibsw_device.plan_device(policy, ("bios",), facts)
        self.assertFalse(plan.bios)
        self.assertIn(("bios", "BIOS_AUTO_UPDATE_BMC_REJECTED"), plan.issues)

    def test_ib_family_steps_for_all_three_bios_combinations(self):
        fw = (
            "Name  Actual FW        Part Number  FW Source\n"
            "----  ---------------  -----------  ---------\n"
            "BIOS  0ACQF_06.01.003  N/A          default\n"
        )
        facts = SimpleNamespace(os_version="25.02.8008", firmware_record=_fw_record(fw))
        fake_pkg_info = SimpleNamespace(
            file="0ACQF.cab", path="/srv/http/images/firmware/0ACQF.cab", url=None, size=100, sha256="a" * 64
        )

        # 1) auto_update only -> 1 package-less step
        p1 = contract.normalize_upgrade(
            _global_doc({"auto_update": True, "version": "0ACQF_06.01.009"}),
            selected=("bios",),
            method="scp",
        )
        plan1 = ibsw_device.plan_device(p1, ("bios",), facts)
        steps1 = ibsw_device.IbFamily(p1).steps(plan1, "bios", {})
        self.assertEqual(len(steps1), 1)
        self.assertEqual((steps1[0].component, steps1[0].package_index, steps1[0].packages, steps1[0].target_version),
                         ("bios", 0, (), "0ACQF_06.01.009"))

        # 2) file only -> 1 file-based step
        p2 = contract.normalize_upgrade(
            _global_doc({"sub_dir": "firmware", "file": "0ACQF.cab", "version": "0ACQF_06.01.009"}),
            selected=("bios",),
            method="scp",
        )
        plan2 = ibsw_device.plan_device(p2, ("bios",), facts)
        steps2 = ibsw_device.IbFamily(p2).steps(plan2, "bios", {p2.bios.path: fake_pkg_info})
        self.assertEqual(len(steps2), 1)
        self.assertEqual((steps2[0].package_index, steps2[0].packages), (0, (fake_pkg_info,)))

        # 3) auto_update + file -> 2 ordered steps: index 0 package-less auto, index 1 file fallback
        p3 = contract.normalize_upgrade(
            _global_doc({"auto_update": True, "sub_dir": "firmware", "file": "0ACQF.cab", "version": "0ACQF_06.01.009"}),
            selected=("bios",),
            method="scp",
        )
        plan3 = ibsw_device.plan_device(p3, ("bios",), facts)
        steps3 = ibsw_device.IbFamily(p3).steps(plan3, "bios", {p3.bios.path: fake_pkg_info})
        self.assertEqual(len(steps3), 2)
        self.assertEqual((steps3[0].package_index, steps3[0].packages), (0, ()))
        self.assertEqual((steps3[1].package_index, steps3[1].packages), (1, (fake_pkg_info,)))

    def test_w1_system_image_cleanup_safety_gate_strict_hold_skip_uninstall(self):
        # 1) Standard dual-slot safe -> UNINSTALL non-running partition
        dual_safe = (
            "Partition  Version          Status\n"
            "---------  ---------------  -------------\n"
            "1          nvos-25.02.8008  current next\n"
            "2          nvos-25.02.7002  standby\n"
        ).encode("ascii")
        decision, slot, _reason = contract.decide_bios_auto_image_cleanup(
            contract.parse_system_image_state(dual_safe)
        )
        self.assertEqual((decision, slot), ("UNINSTALL", "2"))

        dual_slot2_active = (
            "Partition  Version          Status\n"
            "---------  ---------------  -------------\n"
            "1          nvos-25.02.7002  standby\n"
            "2          nvos-25.02.8008  current next\n"
        ).encode("ascii")
        decision, slot, _reason = contract.decide_bios_auto_image_cleanup(
            contract.parse_system_image_state(dual_slot2_active)
        )
        self.assertEqual((decision, slot), ("UNINSTALL", "1"))

        # 2) Single slot or explicitly empty Slot 2 -> SKIP (never UNINSTALL or HOLD)
        for empty_case in (
            (
                "Partition  Version          Status\n"
                "---------  ---------------  -------------\n"
                "1          nvos-25.02.8008  current next\n"
            ),
            (
                "Partition  Version          Status\n"
                "---------  ---------------  -------------\n"
                "1          nvos-25.02.8008  current next\n"
                "2          empty            none\n"
            ),
            (
                "Current: 1\n"
                "Next: 1\n"
                "Slot 1: nvos-25.02.8008\n"
                "Slot 2: empty\n"
            ),
            (
                "Current: 1\n"
                "Next: 1\n"
                "Partition 1: nvos-25.02.8008\n"
                "Partition 2:\n"
            ),
        ):
            with self.subTest(empty_case=empty_case.splitlines()[-1]):
                decision, slot, _reason = contract.decide_bios_auto_image_cleanup(
                    contract.parse_system_image_state(empty_case.encode("ascii"))
                )
                self.assertEqual((decision, slot), ("SKIP", None))

        # 3) Strict fail-safe HOLD cases (W1): conflicting headers/flags, duplicate slots, Partition 3, ambiguous text
        hold_cases = {
            "next_differs_from_current": (
                "Partition  Version          Status\n"
                "---------  ---------------  -------------\n"
                "1          nvos-25.02.8008  current\n"
                "2          nvos-25.02.7002  next\n"
            ),
            "conflicting_next_header_vs_row": (
                "Next: 2\n"
                "Partition  Version          Status\n"
                "---------  ---------------  -------------\n"
                "1          nvos-25.02.8008  current next\n"
                "2          nvos-25.02.7002  standby\n"
            ),
            "conflicting_current_header_vs_row": (
                "Current: 2\n"
                "Partition  Version          Status\n"
                "---------  ---------------  -------------\n"
                "1          nvos-25.02.8008  current next\n"
                "2          nvos-25.02.7002  standby\n"
            ),
            "duplicate_next_headers": (
                "Current: 1\n"
                "Next: 1\n"
                "Next: 2\n"
                "Slot 1: nvos-25.02.8008\n"
                "Slot 2: nvos-25.02.7002\n"
            ),
            "duplicate_slot_declarations": (
                "Partition  Version          Status\n"
                "---------  ---------------  -------------\n"
                "1          nvos-25.02.8008  current next\n"
                "2          nvos-25.02.7002  standby\n"
                "2          nvos-25.02.6077  standby\n"
            ),
            "duplicate_slot_empty_and_occupied": (
                "Current: 1\n"
                "Next: 1\n"
                "Slot 1: nvos-25.02.8008\n"
                "Slot 2: empty\n"
                "Slot 2: nvos-25.02.7002\n"
            ),
            "unknown_partition_3_table": (
                "Partition  Version          Status\n"
                "---------  ---------------  -------------\n"
                "1          nvos-25.02.8008  current next\n"
                "2          nvos-25.02.7002  standby\n"
                "3          nvos-25.02.6077  standby\n"
            ),
            "unknown_partition_3_single_plus_3": (
                "Current: 1\n"
                "Next: 1\n"
                "Partition 1: nvos-25.02.8008\n"
                "Partition 3: nvos-25.02.6077\n"
            ),
            "unknown_slot_0": (
                "Current: 1\n"
                "Next: 1\n"
                "Slot 0: nvos-25.02.6077\n"
                "Slot 1: nvos-25.02.8008\n"
            ),
            "ambiguous_slot_flag": (
                "Partition  Version          Status\n"
                "---------  ---------------  -------------\n"
                "1          nvos-25.02.8008  current next\n"
                "2          nvos-25.02.7002  mystery-state\n"
            ),
            "ambiguous_slot_version": (
                "Partition  Version          Status\n"
                "---------  ---------------  -------------\n"
                "1          nvos-25.02.8008  current next\n"
                "2          ???              standby\n"
            ),
            "ambiguous_unrecognized_line": (
                "Partition  Version          Status\n"
                "---------  ---------------  -------------\n"
                "1          nvos-25.02.8008  current next\n"
                "2          nvos-25.02.7002  standby\n"
                "PartitionX unexpected layout row\n"
            ),
            "install_in_progress": (
                "Install status: installing\n"
                "Partition  Version          Status\n"
                "---------  ---------------  -------------\n"
                "1          nvos-25.02.8008  current next\n"
                "2          nvos-25.02.7002  standby\n"
            ),
            "rollback_protected": (
                "Rollback: protected\n"
                "Partition  Version          Status\n"
                "---------  ---------------  -------------\n"
                "1          nvos-25.02.8008  current next\n"
                "2          nvos-25.02.7002  standby\n"
            ),
        }
        for name, raw in hold_cases.items():
            with self.subTest(hold_case=name):
                state = contract.parse_system_image_state(raw.encode("ascii"))
                decision, slot, _reason = contract.decide_bios_auto_image_cleanup(state)
                self.assertEqual(decision, "HOLD", f"{name} must HOLD, got {decision} ({_reason})")
                self.assertIsNone(slot)

    def test_a1_pre_uninstall_rejects_failed_unavailable_and_contradictory_empty_slots(self):
        """FB7 A1: Slot 2 with failed/unavailable/error/pending or contradictory empty flag must HOLD."""
        a1_hold_cases = {
            "slot2_bare_failed": (
                "Partition  Version          Status\n"
                "---------  ---------------  -------------\n"
                "1          nvos-25.02.8008  current next\n"
                "2          failed\n"
            ),
            "slot2_unavailable_standby": (
                "Partition  Version          Status\n"
                "---------  ---------------  -------------\n"
                "1          nvos-25.02.8008  current next\n"
                "2          unavailable      standby\n"
            ),
            "slot2_error_standby": (
                "Partition  Version          Status\n"
                "---------  ---------------  -------------\n"
                "1          nvos-25.02.8008  current next\n"
                "2          error            standby\n"
            ),
            "slot2_unknown_standby": (
                "Partition  Version          Status\n"
                "---------  ---------------  -------------\n"
                "1          nvos-25.02.8008  current next\n"
                "2          unknown          standby\n"
            ),
            "slot2_pending_standby": (
                "Partition  Version          Status\n"
                "---------  ---------------  -------------\n"
                "1          nvos-25.02.8008  current next\n"
                "2          pending          standby\n"
            ),
            "slot2_installing_standby": (
                "Partition  Version          Status\n"
                "---------  ---------------  -------------\n"
                "1          nvos-25.02.8008  current next\n"
                "2          installing       standby\n"
            ),
            "slot2_version_with_empty_flag": (
                "Partition  Version          Status\n"
                "---------  ---------------  -------------\n"
                "1          nvos-25.02.8008  current next\n"
                "2          nvos-25.02.7002  empty\n"
            ),
            "slot2_version_with_none_flag": (
                "Partition  Version          Status\n"
                "---------  ---------------  -------------\n"
                "1          nvos-25.02.8008  current next\n"
                "2          nvos-25.02.7002  none\n"
            ),
            "slot2_version_without_status_column": (
                "Partition  Version          Status\n"
                "---------  ---------------  -------------\n"
                "1          nvos-25.02.8008  current next\n"
                "2          nvos-25.02.7002\n"
            ),
            "slot2_key_value_without_explicit_standby": (
                "Current: 1\n"
                "Next: 1\n"
                "Slot 1: nvos-25.02.8008\n"
                "Slot 2: nvos-25.02.7002\n"
            ),
        }
        for name, raw in a1_hold_cases.items():
            with self.subTest(a1_hold_case=name):
                parsed = contract.parse_system_image_state(raw.encode("ascii"))
                decision, slot, reason = contract.decide_bios_auto_image_cleanup(parsed)
                self.assertEqual(decision, "HOLD", f"{name} must HOLD, got {decision} ({reason})")
                self.assertIsNone(slot)

    def test_compare_commands_allows_bios_auto_update_enabled(self):
        before = (
            "nv set system hostname sw01\n"
            "nv set platform firmware BIOS auto-update disabled\n"
        )
        after = (
            "nv set system hostname sw01\n"
            "nv set platform firmware BIOS auto-update enabled\n"
        )
        diff = contract.compare_commands(before, after)
        self.assertEqual(diff.state, "PASS")

        # Dropping enabled back to missing must still HOLD
        diff_drop = contract.compare_commands(after, "nv set system hostname sw01\n")
        self.assertEqual(diff_drop.state, "HOLD")

    def test_observer_accepts_bios_at_or_above_target(self):
        policy = contract.normalize_upgrade(
            _global_doc({"auto_update": True, "version": "0ACQF_06.01.008"}),
            selected=("bios",),
            method="scp",
        )
        dispatch = SimpleNamespace(component="bios", target_version="0ACQF_06.01.008")
        fw_newer = _fw_record(
            "Name  Actual FW        Part Number  FW Source\n"
            "----  ---------------  -----------  ---------\n"
            "BIOS  0ACQF_06.01.009  N/A          default\n"
        )
        actual_os = observer._assess_component_versions(policy, dispatch, _os_record(), fw_newer)
        self.assertEqual(actual_os, "25.02.8008")

        fw_older = _fw_record(
            "Name  Actual FW        Part Number  FW Source\n"
            "----  ---------------  -----------  ---------\n"
            "BIOS  0ACQF_06.01.003  N/A          default\n"
        )
        with self.assertRaises(ValueError):
            observer._assess_component_versions(policy, dispatch, _os_record(), fw_older)


class TestReqBiosAutoWorkflows(unittest.TestCase):
    def test_combo1_packageless_auto_update_cleanup_gate_and_up_to_date_short_circuit(self):
        """End-to-end Combination 1 (auto_update=True without file):
        - sw01 (canary): 2 slots occupied -> UNINSTALL non-running image, enable auto-update, reboot -> 06.01.009 UPGRADED
        - sw02: Slot 2 empty -> SKIP uninstall, enable auto-update, reboot -> 06.01.010 (> target) UPGRADED
        - sw03: Partition 3 / conflicting Next -> HOLD (REVIEW_REQUIRED), zero uninstall/reboot
        - sw04: already >= target even with BMC -> AT_TARGET, zero writes
        """
        world = BiosWorkflowWorld(
            self,
            [("sw01", "25.02.8008"), ("sw02", "25.02.8008"), ("sw03", "25.02.8008"), ("sw04", "25.02.8008")],
            ["auto_update: true", "version: '0ACQF_06.01.009'"],
        )
        # Remove 0ACQF.cab from disk to prove Combo 1 requires NO BIOS package file at all!
        (world.http / "firmware" / "0ACQF.cab").unlink()

        (world.switches["sw01"].state / "system_image").write_text(
            "Partition  Version          Status\n"
            "---------  ---------------  -------------\n"
            "1          nvos-25.02.8008  current next\n"
            "2          nvos-25.02.7002  standby\n",
            encoding="utf-8",
        )
        (world.switches["sw01"].state / "bios_auto_offer").write_text("0ACQF_06.01.009", encoding="utf-8")

        (world.switches["sw02"].state / "system_image").write_text(
            "Partition  Version          Status\n"
            "---------  ---------------  -------------\n"
            "1          nvos-25.02.8008  current next\n"
            "2          empty            none\n",
            encoding="utf-8",
        )
        (world.switches["sw02"].state / "bios_auto_offer").write_text("0ACQF_06.01.010", encoding="utf-8")

        (world.switches["sw03"].state / "system_image").write_text(
            "Next: 2\n"
            "Partition  Version          Status\n"
            "---------  ---------------  -------------\n"
            "1          nvos-25.02.8008  current next\n"
            "2          nvos-25.02.7002  standby\n"
            "3          nvos-25.02.6077  standby\n",
            encoding="utf-8",
        )
        (world.switches["sw03"].state / "bios_auto_offer").write_text("0ACQF_06.01.009", encoding="utf-8")

        (world.switches["sw04"].state / "bios").write_text("0ACQF_06.01.009", encoding="utf-8")
        (world.switches["sw04"].state / "bmc").write_text("1.2.3", encoding="utf-8")

        code, out = world.run("--bios", "--upgrade", "-y")
        self.assertEqual(code, 3, out)
        run_dir = world.latest_run()
        report = json.loads((run_dir / "run-report.json").read_text(encoding="utf-8"))
        by_host = {row["hostname"]: row for row in report["devices"]}

        self.assertEqual(by_host["sw01"]["category"], "UPGRADED", out)
        self.assertIn("uninstall_system_image", world.actions("sw01"))
        self.assertIn("set_bios_auto_update_enabled", world.actions("sw01"))
        self.assertIn("reboot_system", world.actions("sw01"))

        self.assertEqual(by_host["sw02"]["category"], "UPGRADED", out)
        self.assertNotIn("uninstall_system_image", world.actions("sw02"))
        self.assertIn("set_bios_auto_update_enabled", world.actions("sw02"))
        self.assertIn("reboot_system", world.actions("sw02"))

        self.assertEqual(by_host["sw03"]["category"], "REVIEW_REQUIRED", out)
        self.assertEqual(by_host["sw03"]["reason"], "BIOS_AUTO_IMAGE_CLEANUP_HOLD")
        self.assertEqual(world.actions("sw03"), [], "HOLD switch must not uninstall image or reboot")
        self.assertTrue((run_dir / "devices/sw03/bios-auto-image-before.json").is_file())

        self.assertEqual(by_host["sw04"]["category"], "AT_TARGET", out)
        self.assertEqual(world.actions("sw04"), [], "UP_TO_DATE switch must perform zero writes")

    def test_combo2_file_only_classic_upgrade(self):
        """End-to-end Combination 2 (file only, auto_update=False): uses BIOS package file directly."""
        world = BiosWorkflowWorld(
            self,
            [("sw01", "25.02.8008")],
            ["sub_dir: firmware", "file: 0ACQF.cab", "version: '0ACQF_06.01.009'"],
        )
        (world.switches["sw01"].state / "bios_file_offer").write_text("0ACQF_06.01.009", encoding="utf-8")
        code, out = world.run("--bios", "--upgrade", "-y")
        self.assertEqual(code, 0, out)
        self.assertEqual((world.switches["sw01"].state / "bios").read_text(encoding="utf-8"), "0ACQF_06.01.009")
        self.assertEqual(world.actions("sw01"), ["fetch_bios_file:0ACQF.cab", "install_bios_file:0ACQF.cab"])

    def test_combo3_auto_update_reaches_target_without_flashing_fallback_file(self):
        """End-to-end Combination 3A (auto_update=True + file):
        Attempts BIOS_AUTO first; when post-reboot BIOS >= target, NEVER downloads or flashes 0ACQF.cab!
        """
        world = BiosWorkflowWorld(
            self,
            [("sw01", "25.02.8008"), ("sw02", "25.02.8008")],
            ["auto_update: true", "sub_dir: firmware", "file: 0ACQF.cab", "version: '0ACQF_06.01.009'"],
        )
        for name in ("sw01", "sw02"):
            (world.switches[name].state / "bios_auto_offer").write_text("0ACQF_06.01.009", encoding="utf-8")
            (world.switches[name].state / "bios_file_offer").write_text("0ACQF_06.01.009", encoding="utf-8")

        code, out = world.run("--bios", "--upgrade", "-y")
        self.assertEqual(code, 0, out)
        for name in ("sw01", "sw02"):
            self.assertEqual((world.switches[name].state / "bios").read_text(encoding="utf-8"), "0ACQF_06.01.009")
            self.assertIn("set_bios_auto_update_enabled", world.actions(name))
            self.assertIn("reboot_system", world.actions(name))
            self.assertFalse(
                any(act.startswith(("fetch_bios_file:", "install_bios_file:")) for act in world.actions(name)),
                f"{name} must not flash 0ACQF.cab when BIOS_AUTO already reached target: {world.actions(name)}",
            )
            self.assertFalse((world.switches[name].home / "0ACQF.cab").exists())

    def test_combo3_post_reboot_below_target_falls_back_to_bios_file_and_keeps_separate_evidence(self):
        """End-to-end Combination 3B (auto_update=True + file):
        BIOS_AUTO reboots to 0ACQF_06.01.006 (< 0ACQF_06.01.009); falls back to 0ACQF.cab -> 0ACQF_06.01.009!
        Preserves separate before/dispatch/verify evidence for bios_auto and bios.
        """
        world = BiosWorkflowWorld(
            self,
            [("sw01", "25.02.8008"), ("sw02", "25.02.8008")],
            ["auto_update: true", "sub_dir: firmware", "file: 0ACQF.cab", "version: '0ACQF_06.01.009'"],
        )
        for name in ("sw01", "sw02"):
            (world.switches[name].state / "bios_auto_offer").write_text("0ACQF_06.01.006", encoding="utf-8")
            (world.switches[name].state / "bios_file_offer").write_text("0ACQF_06.01.009", encoding="utf-8")

        code, out = world.run("--bios", "--upgrade", "-y")
        self.assertEqual(code, 0, out)
        run_dir = world.latest_run()
        report = json.loads((run_dir / "run-report.json").read_text(encoding="utf-8"))
        for row in report["devices"]:
            self.assertEqual(row["category"], "UPGRADED", row)
            name = row["hostname"]
            self.assertEqual((world.switches[name].state / "bios").read_text(encoding="utf-8"), "0ACQF_06.01.009")
            self.assertEqual(
                world.actions(name),
                [
                    "set_bios_auto_update_enabled",
                    "config_save",
                    "reboot_system",
                    "fetch_bios_file:0ACQF.cab",
                    "install_bios_file:0ACQF.cab",
                ],
            )
            dev_dir = run_dir / "devices" / name
            self.assertTrue((dev_dir / "before-bios_auto.commands").is_file())
            self.assertTrue((dev_dir / "before-bios.commands").is_file())
            self.assertTrue((dev_dir / "verify-bios_auto.json").is_file())
            self.assertTrue((dev_dir / "verify-bios.json").is_file())
            v_auto = json.loads((dev_dir / "verify-bios_auto.json").read_text(encoding="utf-8"))
            v_file = json.loads((dev_dir / "verify-bios.json").read_text(encoding="utf-8"))
            self.assertEqual(v_auto["state"], "BIOS_FALLBACK_REQUIRED")
            self.assertEqual(v_auto["observed_bios"], "0ACQF_06.01.006")
            self.assertEqual(v_file["state"], "VERIFIED")

    def test_combo3_health_degraded_after_bios_auto_stops_without_flashing_fallback_file(self):
        """REQ-BIOS-AUTO 3.3: post-reboot health degradation after BIOS_AUTO must NOT trigger file fallback."""
        world = BiosWorkflowWorld(
            self,
            [("sw01", "25.02.8008")],
            ["auto_update: true", "sub_dir: firmware", "file: 0ACQF.cab", "version: '0ACQF_06.01.009'"],
        )
        (world.switches["sw01"].state / "bios_auto_offer").write_text("0ACQF_06.01.006", encoding="utf-8")
        (world.switches["sw01"].state / "bios_file_offer").write_text("0ACQF_06.01.009", encoding="utf-8")
        (world.switches["sw01"].state / "post_auto_health").write_text(
            "            operational  applied\n"
            "----------  -----------  -------\n"
            "status      Not OK\n"
            "status-led  amber\n\n"
            "Health issues\n"
            "=============\n"
            "Component  Status information\n"
            "---------  ------------------\n"
            "Fan1       Fan speed low\n",
            encoding="utf-8",
        )
        code, out = world.run("--bios", "--upgrade", "-y")
        self.assertEqual(code, 3, out)
        report = json.loads((world.latest_run() / "run-report.json").read_text(encoding="utf-8"))
        self.assertEqual(report["devices"][0]["category"], "UNKNOWN")
        self.assertEqual(report["devices"][0]["reason"], "HEALTH_DEGRADED")
        self.assertFalse(
            any(act.startswith(("fetch_bios_file:", "install_bios_file:")) for act in world.actions("sw01"))
        )

    def test_a1_rendered_bios_auto_script_aborts_before_enable_save_or_reboot_when_post_uninstall_fails(self):
        """FB7 A1: rendered step + mock nv must verify post-uninstall image cleanup before enable/save/reboot."""
        import subprocess

        policy = contract.normalize_upgrade(
            _global_doc({"auto_update": True, "version": "0ACQF_06.01.009"}),
            selected=("bios",),
            method="local",
        )
        device = contract.InventoryDevice("sw01", "192.0.2.71", "02:00:00:00:00:47")

        def run_isolated_step(
            nv_body: str,
            *,
            permit_payload: bytes = (
                b"UNINSTALL_APPROVED\n"
                b"current_slot=1\n"
                b"current_version=nvos-25.02.8008\n"
                b"target_slot=2\n"
                b"target_version=nvos-25.02.7002\n"
            ),
        ):
            with tempfile.TemporaryDirectory(prefix="a1-step-") as tmp:
                base = Path(tmp).resolve()
                switch_dir = base / "home" / "admin"
                step_dir = switch_dir / ".ibsw-r1-sw01-bios_auto"
                bin_dir = base / "bin"
                step_dir.mkdir(parents=True, mode=0o700)
                bin_dir.mkdir(parents=True, mode=0o755)
                calls_file = base / "nv.calls"
                state_dir = base / "state"
                state_dir.mkdir(mode=0o700)

                step = ibsw_device.render_step(
                    policy, device, component="bios", package_index=0, run_id="r1", switch_dir=str(switch_dir)
                )
                step_sh = step_dir / "step.sh"
                step_sh.write_bytes(step.script)
                step_sh.chmod(0o700)
                (step_dir / "uninstall-nonrunning-image.permit").write_bytes(permit_payload)
                (step_dir / "uninstall-nonrunning-image.permit").chmod(0o600)

                nv_script = bin_dir / "nv"
                nv_script.write_text("#!" + sys.executable + "\n" + textwrap.dedent(nv_body), encoding="utf-8")
                nv_script.chmod(0o755)

                env = {
                    "PATH": f"{bin_dir}:/usr/bin:/bin",
                    "FAKE_CALLS": str(calls_file),
                    "FAKE_STATE": str(state_dir),
                    "IBSW_IMAGE_VERIFY_SLEEP_SECONDS": "0.01",
                    "LC_ALL": "C",
                }
                proc = subprocess.run(
                    ["/bin/bash", str(step_sh)],
                    cwd=str(step_dir),
                    env=env,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=False,
                )
                calls = (
                    calls_file.read_text(encoding="utf-8").splitlines()
                    if calls_file.exists()
                    else []
                )
                return proc, calls

        # 1) Exact FB7 A1 reproduction: nv returns 0, but Slot 2 remains occupied after uninstall.
        proc_unchanged, calls_unchanged = run_isolated_step(
            """
            import os, sys
            with open(os.environ["FAKE_CALLS"], "a", encoding="utf-8") as fh:
                fh.write(" ".join(sys.argv[1:]) + "\\n")
            if sys.argv[1:] == ["show", "system", "image"]:
                print("Partition  Version          Status")
                print("---------  ---------------  ------------")
                print("1          nvos-25.02.8008  current next")
                print("2          nvos-25.02.7002  standby")
            sys.exit(0)
            """
        )
        self.assertNotEqual(proc_unchanged.returncode, 0, proc_unchanged.stdout + proc_unchanged.stderr)
        self.assertIn("action uninstall system image force", calls_unchanged)
        for forbidden in (
            "set platform firmware BIOS auto-update enabled",
            "config apply -y",
            "config save",
            "action reboot system",
        ):
            self.assertNotIn(forbidden, calls_unchanged, f"must not execute {forbidden} on failed verification")
        self.assertNotIn("IBSW_EXPECTED_EFFECT=", proc_unchanged.stdout)

        # 2) Post-uninstall current slot/version unexpectedly altered -> abort with zero enable/save/reboot.
        proc_swapped, calls_swapped = run_isolated_step(
            """
            import os, sys
            state = os.environ["FAKE_STATE"]
            with open(os.environ["FAKE_CALLS"], "a", encoding="utf-8") as fh:
                fh.write(" ".join(sys.argv[1:]) + "\\n")
            marker = os.path.join(state, "uninstalled")
            if sys.argv[1:] == ["action", "uninstall", "system", "image", "force"]:
                open(marker, "w").write("1")
                sys.exit(0)
            if sys.argv[1:] == ["show", "system", "image"]:
                if os.path.exists(marker):
                    print("Partition  Version          Status")
                    print("---------  ---------------  ------------")
                    print("1          empty            none")
                    print("2          nvos-25.02.7002  current next")
                else:
                    print("Partition  Version          Status")
                    print("---------  ---------------  ------------")
                    print("1          nvos-25.02.8008  current next")
                    print("2          nvos-25.02.7002  standby")
            sys.exit(0)
            """
        )
        self.assertNotEqual(proc_swapped.returncode, 0)
        self.assertNotIn("set platform firmware BIOS auto-update enabled", calls_swapped)
        self.assertNotIn("action reboot system", calls_swapped)

        # 3) Async cleanup completes on poll #3 -> succeeds and runs enable, apply, save, reboot.
        proc_async, calls_async = run_isolated_step(
            """
            import os, sys
            state = os.environ["FAKE_STATE"]
            with open(os.environ["FAKE_CALLS"], "a", encoding="utf-8") as fh:
                fh.write(" ".join(sys.argv[1:]) + "\\n")
            cnt_file = os.path.join(state, "polls")
            if sys.argv[1:] == ["action", "uninstall", "system", "image", "force"]:
                open(cnt_file, "w").write("0")
                sys.exit(0)
            if sys.argv[1:] == ["show", "system", "image"]:
                if not os.path.exists(cnt_file):
                    print("Partition  Version          Status")
                    print("---------  ---------------  ------------")
                    print("1          nvos-25.02.8008  current next")
                    print("2          nvos-25.02.7002  standby")
                else:
                    n = int(open(cnt_file).read()) + 1
                    open(cnt_file, "w").write(str(n))
                    if n < 3:
                        print("Partition  Version          Status")
                        print("---------  ---------------  ------------")
                        print("1          nvos-25.02.8008  current next")
                        print("2          nvos-25.02.7002  standby")
                    else:
                        print("Partition  Version          Status")
                        print("---------  ---------------  ------------")
                        print("1          nvos-25.02.8008  current next")
                        print("2          empty            none")
            sys.exit(0)
            """
        )
        self.assertEqual(proc_async.returncode, 0, proc_async.stdout + proc_async.stderr)
        self.assertIn("set platform firmware BIOS auto-update enabled", calls_async)
        self.assertIn("config apply -y", calls_async)
        self.assertIn("config save", calls_async)
        self.assertIn("action reboot system", calls_async)

        # 4) Full BiosWorkflowWorld Combo 3 (auto_update + fallback file): when uninstall fails to clear Slot 2,
        #    device ends FAILED (BIOS_AUTO_UNINSTALL_IMAGE) with zero enable/reboot AND zero 0ACQF.cab fallback!
        world = BiosWorkflowWorld(
            self,
            [("sw01", "25.02.8008")],
            ["auto_update: true", "sub_dir: firmware", "file: 0ACQF.cab", "version: '0ACQF_06.01.009'"],
        )
        stuck_nv = _BIOS_AUTO_NV_STUB.replace(
            '    write("system_image",\n'
            '          "Partition  Version          Status\\n"\n'
            '          "---------  ---------------  ------------\\n"\n'
            '          "1          nvos-25.02.8008  current next\\n"\n'
            '          "2          empty            none\\n")',
            "    pass  # simulate silent no-op uninstall leaving Partition 2 occupied",
        )
        nv_path = world.switches["sw01"].bin / "nv"
        nv_path.write_text("#!" + sys.executable + "\n" + textwrap.dedent(stuck_nv), encoding="utf-8")
        nv_path.chmod(0o755)
        (world.switches["sw01"].state / "system_image").write_text(
            "Partition  Version          Status\n"
            "---------  ---------------  -------------\n"
            "1          nvos-25.02.8008  current next\n"
            "2          nvos-25.02.7002  standby\n",
            encoding="utf-8",
        )
        (world.switches["sw01"].state / "bios_file_offer").write_text("0ACQF_06.01.009", encoding="utf-8")
        with mock.patch.dict(os.environ, {"IBSW_IMAGE_VERIFY_SLEEP_SECONDS": "0.01"}):
            code, out = world.run("--bios", "--upgrade", "-y")
        self.assertEqual(code, 3, out)
        report = json.loads((world.latest_run() / "run-report.json").read_text(encoding="utf-8"))
        self.assertEqual(report["devices"][0]["category"], "FAILED", report["devices"][0])
        self.assertEqual(report["devices"][0]["reason"], "BIOS_AUTO_UNINSTALL_IMAGE")
        self.assertEqual(world.actions("sw01"), ["uninstall_system_image"])

    def test_a2_dispatch_recheck_blocks_bmc_and_unparseable_bios_without_false_at_target(self):
        """FB7 A2: normal devices whose facts change between precheck and dispatch must NOT become AT_TARGET."""
        world = BiosWorkflowWorld(
            self,
            [("sw01", "25.02.8008"), ("sw02", "25.02.8008"), ("sw03", "25.02.8008"), ("sw04", "25.02.8008")],
            ["auto_update: true", "sub_dir: firmware", "file: 0ACQF.cab", "version: '0ACQF_06.01.009'"],
        )
        for name in ("sw01", "sw02", "sw03", "sw04"):
            (world.switches[name].state / "bios_auto_offer").write_text("0ACQF_06.01.009", encoding="utf-8")
            (world.switches[name].state / "bios_file_offer").write_text("0ACQF_06.01.009", encoding="utf-8")

        real_ops_factory = world.ops_factory

        def mutating_ops_factory(**kwargs):
            live = real_ops_factory(**kwargs)
            real_dispatch = live.dispatch

            def wrapped_dispatch(device, step, **d_kwargs):
                if device.hostname == "sw02":
                    # Low BIOS (.003) + BMC row appearing at dispatch -> must reject, NEVER AT_TARGET!
                    (world.switches["sw02"].state / "bmc").write_text("1.2.3", encoding="utf-8")
                elif device.hostname == "sw03":
                    # Unparseable BIOS version at dispatch -> must pause for review, NEVER AT_TARGET!
                    (world.switches["sw03"].state / "bios").write_text("NOT_A_VERSION", encoding="utf-8")
                elif device.hostname == "sw04":
                    # Already >= target (.009) + BMC row -> genuinely AT_TARGET, zero fallback staging!
                    (world.switches["sw04"].state / "bios").write_text("0ACQF_06.01.009", encoding="utf-8")
                    (world.switches["sw04"].state / "bmc").write_text("1.2.3", encoding="utf-8")
                return real_dispatch(device, step, **d_kwargs)

            live.dispatch = wrapped_dispatch
            return live

        out = io.StringIO()
        argv = [
            "--project", str(world.project),
            "--p2p", str(world.base / "p2p.csv"),
            "--identity", str(world.private),
            "--management-public-key", str(world.public),
            "--known-hosts", str(world.known_hosts),
            "--server-link", "1G",
            "--progress-seconds", "1",
            "--bios", "--upgrade", "-y",
        ]
        code = load_entry().run(
            argv,
            out=out,
            password_reader=lambda _prompt: SENTINEL,
            ops_factory=mutating_ops_factory,
            link_run=world.ip,
            timings=FAST,
        )
        self.assertEqual(code, 3, out.getvalue())
        run_dir = world.latest_run()
        report = json.loads((run_dir / "run-report.json").read_text(encoding="utf-8"))
        by_host = {row["hostname"]: row for row in report["devices"]}

        self.assertEqual(by_host["sw01"]["category"], "UPGRADED")
        self.assertEqual(by_host["sw02"]["category"], "REVIEW_REQUIRED")
        self.assertEqual(by_host["sw02"]["reason"], "BIOS_AUTO_UPDATE_BMC_REJECTED")
        self.assertEqual(world.actions("sw02"), [])
        self.assertFalse((world.switches["sw02"].home / "0ACQF.cab").exists())

        self.assertEqual(by_host["sw03"]["category"], "REVIEW_REQUIRED")
        self.assertEqual(by_host["sw03"]["reason"], "BIOS_VERSION_CHECK_FAILED")
        self.assertEqual(world.actions("sw03"), [])
        self.assertFalse((world.switches["sw03"].home / "0ACQF.cab").exists())

        self.assertEqual(by_host["sw04"]["category"], "AT_TARGET")
        self.assertEqual(world.actions("sw04"), [])
        self.assertFalse((world.switches["sw04"].home / "0ACQF.cab").exists())

        # Clearing the transient anomalies on sw02 & sw03 allows clean recovery to UPGRADED on rerun.
        (world.switches["sw02"].state / "bmc").write_text("", encoding="utf-8")
        (world.switches["sw03"].state / "bios").write_text("0ACQF_06.01.003", encoding="utf-8")
        code_retry, out_retry = world.run("--bios", "--upgrade", "-y")
        self.assertEqual(code_retry, 0, out_retry)
        retry_report = json.loads((world.latest_run() / "run-report.json").read_text(encoding="utf-8"))
        retry_by_host = {row["hostname"]: row for row in retry_report["devices"]}
        self.assertEqual(retry_by_host["sw01"]["category"], "AT_TARGET")
        self.assertEqual(retry_by_host["sw02"]["category"], "UPGRADED")
        self.assertEqual(retry_by_host["sw03"]["category"], "UPGRADED")
        self.assertEqual(retry_by_host["sw04"]["category"], "AT_TARGET")


class TestBug10PythonCore(unittest.TestCase):
    def test_os_fields_subset_and_four_part_version(self):
        flat_extra = (
            "operational\n"
            "-----------  --------------------\n"
            "kernel       6.1.0\n"
            "build-date   2026-01-01\n"
            "image        nvos-25.02.8008.1\n"
            "onie         2025.02\n"
            "extra-field  custom-val\n"
        ).encode("ascii")
        parsed = contract.parse_readonly_query_data(
            contract.record_readonly_query(("nv", "show", "system", "version"), flat_extra, b"", 0)
        )
        self.assertEqual(parsed.state, "TEXT_DATA_PARSED")
        self.assertEqual(dict(parsed.fields)["image_version_text"], "25.02.8008.1")

    def test_firmware_non_target_spaces_tolerated(self):
        fw = (
            "Name  Actual FW        Part Number    FW Source\n"
            "----  ---------------  -------------  -------------\n"
            "BIOS  0ACQF_06.01.009  N/A            default\n"
            "PSU1  Not Specified    Not Specified  Not Specified\n"
        ).encode("ascii")
        fields = dict(contract._documented_firmware_fields(contract._documented_table_lines(fw), targets=("BIOS",)))
        self.assertEqual(fields["BIOS"], "0ACQF_06.01.009")

    def test_health_status_led_accepts_red_and_blue(self):
        for color in ("red", "blue"):
            health = (
                "             operational  applied\n"
                "-----------  -----------  -------\n"
                "status       OK\n"
                f"status-led   {color}\n"
                "Health issues\n"
                "=============\n"
                "No Data\n"
            ).encode("ascii")
            parsed = contract.parse_readonly_query_data(
                contract.record_readonly_query(("nv", "show", "system", "health"), health, b"", 0)
            )
            self.assertEqual(parsed.state, "TEXT_HEALTH_DATA_PARSED")
            self.assertEqual(dict(parsed.fields)["status_led"], color)

    def test_dynamic_bios_prefix_matching(self):
        self.assertEqual(comp.compare_bios_versions("0ACQG_01.02.003", "0ACQG_01.02.004"), -1)
        self.assertEqual(comp.compare_bios_versions("0ACQG_01.02.004", "0ACQG_01.02.004"), 0)
        self.assertEqual(comp.compare_bios_versions("0ACQG_01.02.005", "0ACQG_01.02.004"), 1)
        with self.assertRaises(ValueError):
            comp.compare_bios_versions("0ACQF_06.01.008", "0ACQG_06.01.008")


class TestR213UpgradeOperatorIdentity(unittest.TestCase):
    def test_upgrade_py_uses_operator_identity_directly(self):
        text = (REPO_ROOT / "infiniband/bringup/xdr-upgrade/upgrade.py").read_text(encoding="utf-8")
        self.assertIn("import operator_identity", text)
        self.assertNotIn("gen_operator_reexec_layer", text)


if __name__ == "__main__":
    unittest.main()
