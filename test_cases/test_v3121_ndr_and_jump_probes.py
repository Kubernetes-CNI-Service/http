"""Direct and workflow tests for v3.1.21 WT-21-1D2 (BUG-10 ibsw-check.sh base64 framing & BUG-11 NDR OS-CPLD-upgrade.sh decoupling)."""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import textwrap
import unittest
from unittest import mock

from test_cases.native_cpld_physical_io import owned_test_root


ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(ROOT / "tools"))

import fleet_ssh as ssh  # noqa: E402
import ibsw_device as ib  # noqa: E402
from ibsw_upgrade_contract import InventoryDevice, parse_readonly_query_data  # noqa: E402

IBSW_CHECK_SH = ROOT / "infiniband/bringup/xdr-upgrade/ibsw-check.sh"
NDR_UPGRADE_SH = ROOT / "infiniband/bringup/ndr/OS-CPLD-upgrade.sh"
NDR_COLLECT_SH = ROOT / "infiniband/bringup/ndr/data-collect-IB.sh"

PINNED_PATH = "export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n"
BOOT_ID = "11111111-2222-3333-4444-555555555555"
SAFE_TEST_SECRET = "secret-value"


def _write_exec(path: Path, body: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")
    path.chmod(0o700)
    return path


def _write_py_stub(directory: Path, name: str, code: str) -> Path:
    interpreter = str(Path(sys.executable).resolve(strict=True))
    return _write_exec(directory / name, "#!" + interpreter + "\n" + textwrap.dedent(code))


def _install_ibsw_switch_world(
    base: Path,
    *,
    long_config_show: str,
    version_table: str,
    firmware_table: str,
    health_table: str,
    config_diff_stderr: str = "",
) -> tuple[Path, Path, Path]:
    bin_dir = base / "bin"
    sysroot = base / "sysroot"
    home_dir = base / "home"
    for folder in (
        bin_dir,
        home_dir,
        sysroot / "proc/sys/kernel/random",
        sysroot / "sys/class/net/eth0",
    ):
        folder.mkdir(parents=True, exist_ok=True)
    home_dir.chmod(0o755)
    for rel in (
        "bin/bash",
        "usr/bin/nohup",
        "usr/bin/setsid",
        "usr/bin/python3",
        "usr/bin/scp",
        "usr/bin/ssh",
        "usr/bin/curl",
        "usr/bin/sha256sum",
        "usr/bin/timeout",
    ):
        prog = sysroot / rel
        prog.parent.mkdir(parents=True, exist_ok=True)
        prog.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        prog.chmod(0o755)

    (sysroot / "proc/sys/kernel/random/boot_id").write_text(BOOT_ID + "\n", encoding="utf-8")
    (sysroot / "proc/uptime").write_text("4321.00 1000.00\n", encoding="utf-8")
    (sysroot / "sys/class/net/eth0/address").write_text("02:00:00:00:00:01\n", encoding="utf-8")

    payloads = {
        "config_show": long_config_show,
        "version": version_table,
        "firmware": firmware_table,
        "health": health_table,
        "config_diff_stderr": config_diff_stderr,
    }
    payload_file = base / "nv-payloads.json"
    payload_file.write_text(json.dumps(payloads), encoding="utf-8")

    # Simulate BusyBox/BSD/GNU hybrid trap: rejects non-POSIX `-w0` AND wraps base64 output at 76 columns with CRLF.
    _write_exec(
        bin_dir / "base64",
        """#!/bin/sh
if [ "$#" -gt 0 ]; then
    echo "base64: invalid option: $*" >&2
    exit 1
fi
encoded=$(/usr/bin/base64 | /usr/bin/tr -d '\\r\\n')
[ -n "$encoded" ] || exit 0
printf '%s' "$encoded" | /usr/bin/fold -w 76 | /usr/bin/awk '{printf "%s\\r\\n", $0}'
""",
    )
    _write_py_stub(
        bin_dir,
        "nv",
        f"""
        import json
        import sys

        data = json.load(open({str(payload_file)!r}, encoding="utf-8"))
        words = sys.argv[1:]
        if words == ["config", "show", "-o", "commands"]:
            sys.stdin.read()
            sys.stdout.write(data["config_show"])
        elif words == ["config", "diff", "-o", "commands"]:
            if data["config_diff_stderr"]:
                sys.stderr.write(data["config_diff_stderr"])
                sys.exit(1)
        elif words == ["show", "system", "version"]:
            sys.stdout.write(data["version"])
        elif words == ["show", "platform", "firmware"]:
            sys.stdout.write(data["firmware"])
        elif words == ["show", "system", "health"]:
            sys.stdout.write(data["health"])
        else:
            sys.stderr.write("unexpected nv args: " + " ".join(words) + "\\n")
            sys.exit(2)
        """,
    )
    _write_exec(bin_dir / "hostname", "#!/bin/sh\necho ib-leaf-01\n")
    _write_exec(bin_dir / "timeout", '#!/bin/sh\nshift\nexec "$@"\n')
    _write_exec(
        bin_dir / "mktemp",
        '#!/bin/sh\nexec /usr/bin/mktemp "${TMPDIR%/}/ibsw-item.XXXXXX"\n',
    )
    _write_exec(
        bin_dir / "stat",
        """#!/bin/sh
fmt="$2"
shift $(( $# - 1 ))
if [ "$fmt" = "%s" ]; then
    /usr/bin/wc -c < "$1" | /usr/bin/tr -d ' '
else
    /usr/bin/stat -f %m "$1" 2>/dev/null || /usr/bin/stat -c %Y "$1"
fi
""",
    )
    _write_exec(
        bin_dir / "sha256sum",
        """#!/bin/sh
shift $(( $# - 1 ))
if [ -x /usr/bin/sha256sum ]; then
    exec /usr/bin/sha256sum -- "$1"
else
    exec /usr/bin/shasum -a 256 "$1"
fi
""",
    )
    _write_exec(bin_dir / "getent", "#!/bin/sh\necho 'admin:x:1000:1000::/home/admin:/bin/bash'\n")
    _write_exec(bin_dir / "systemctl", "#!/bin/sh\nprintf 'ActiveState=active\\nSubState=running\\n'\n")
    _write_exec(bin_dir / "pgrep", "#!/bin/sh\nexit 1\n")
    return bin_dir, sysroot, home_dir


class IbswCheckBase64FramingDirectTests(unittest.TestCase):
    """Direct tests for BUG-10 base64 line-wrap stripping in ibsw-check.sh."""

    def test_check_script_pipes_base64_through_tr_without_nonportable_w0(self) -> None:
        source = IBSW_CHECK_SH.read_text(encoding="utf-8")
        self.assertNotIn("base64 -w", source)
        self.assertRegex(source, r"b64\(\)\s*\{\s*base64\s*\|\s*tr\s+-d\s+'\\r\\n';\s*\}")

    def test_precheck_long_stdout_and_stderr_stay_single_line_under_76_col_wrapping_base64(self) -> None:
        long_config = "".join(
            f"nv set interface ibp{idx} link state up\n"
            f"nv set interface ibp{idx} description 'uplink-port-{idx:03d}-long-line-padding'\n"
            for idx in range(1, 16)
        )
        long_stderr = (
            "nvued warning: transient lock contention while reading candidate diff across "
            "multiple configuration sections; diagnostic frame exceeds 76 base64 columns.\n"
        ) * 2
        version_text = (
            "                operational\n"
            "--------------  -----------\n"
            "product-release  25.02.8008\n"
            "image\n"
            "  build-id      nvos-25.02.8008\n"
        )
        firmware_text = (
            "Component  Actual FW             Part Number\n"
            "---------  --------------------  ----------------\n"
            "BIOS       0ACQF_06.01.008       N/A\n"
            "CPLD1      CPLD000123_REV0400    N/A\n"
        )
        health_text = "status  OK\n"

        with tempfile.TemporaryDirectory() as tmp:
            bin_dir, sysroot, home_dir = _install_ibsw_switch_world(
                Path(tmp),
                long_config_show=long_config,
                version_table=version_text,
                firmware_table=firmware_text,
                health_table=health_text,
                config_diff_stderr=long_stderr,
            )
            (home_dir / "pkg.bin").write_bytes(b"package-payload-bytes" * 8)
            owned = str(owned_test_root())
            env = {
                "PATH": f"{bin_dir}:/usr/bin:/bin",
                "IBSW_SYSROOT": str(sysroot),
                "LC_ALL": "C",
                "TMPDIR": owned,
                "HTTP_TEST_OWNED_ROOT": owned,
            }
            completed = subprocess.run(
                ["/bin/bash", "-s", "--", "precheck", str(home_dir), "pkg.bin"],
                input=IBSW_CHECK_SH.read_bytes(),
                capture_output=True,
                env=env,
                timeout=30,
                check=False,
            )
            self.assertEqual(0, completed.returncode, completed.stderr.decode("utf-8", "replace"))
            raw_stdout = completed.stdout
            self.assertNotIn(b"\r", raw_stdout)
            lines = raw_stdout.decode("ascii").splitlines()
            self.assertEqual("IBSW_CHECK_BEGIN precheck", lines[0])
            self.assertEqual("IBSW_CHECK_END ok", lines[-1])

            parsed: dict[str, tuple[int, bytes, bytes]] = {}
            for line in lines[1:-1]:
                self.assertTrue(line.startswith("IBSW_ITEM "), line)
                parts = line.split(" ")
                self.assertEqual(5, len(parts), f"wrapped base64 broke IBSW_ITEM framing: {line!r}")
                name = parts[1]
                rc = int(parts[2])
                out_bytes = b"" if parts[3] == "-" else base64.b64decode(parts[3], validate=True)
                err_bytes = b"" if parts[4] == "-" else base64.b64decode(parts[4], validate=True)
                parsed[name] = (rc, out_bytes, err_bytes)

            self.assertGreater(len(base64.b64encode(long_config.encode("utf-8"))), 76 * 5)
            self.assertEqual((0, long_config.encode("utf-8"), b""), parsed["config_show"])
            self.assertEqual((1, b"", long_stderr.encode("utf-8")), parsed["config_diff"])
            self.assertEqual((0, firmware_text.encode("utf-8"), b""), parsed["firmware"])


class IbswCheckObserverWorkflowTests(unittest.TestCase):
    """Workflow tests across ibsw-check.sh + tools/ibsw_device.py + tools/ibsw_upgrade_contract.py."""

    def test_ibsw_device_run_check_and_observation_consume_long_wrapped_base64_frames(self) -> None:
        long_config = "".join(
            f"nv set system ntp server 192.0.2.{10 + idx} iburst\n"
            f"nv set interface swp{idx} link mtu 9216\n"
            for idx in range(1, 20)
        )
        version_text = (
            "                operational\n"
            "--------------  -----------\n"
            "onie            2026.02-5.3.0006-115200\n"
            "kernel          6.1.0-cl-1-amd64\n"
            "base-os         Debian GNU/Linux 12 (bookworm)\n"
            "product-release  25.02.8008\n"
            "image\n"
            "  build-id      nvos-25.02.8008\n"
            "  build-date    2026-01-15\n"
        )
        firmware_text = (
            "Name       Actual FW             Part Number       FW Source\n"
            "---------  --------------------  ----------------  ---------\n"
            "BIOS       0ACQF_06.01.008       N/A               default\n"
            "CPLD1      CPLD000123_REV0400    N/A               default\n"
            "CPLD2      CPLD000124_REV0400    N/A               default\n"
            "CPLD3      CPLD000125_REV0400    N/A               default\n"
        )
        health_text = (
            "                operational\n"
            "--------------  -----------\n"
            "status          OK\n"
            "status-led      green\n"
        )

        with tempfile.TemporaryDirectory() as tmp:
            bin_dir, sysroot, home_dir = _install_ibsw_switch_world(
                Path(tmp),
                long_config_show=long_config,
                version_table=version_text,
                firmware_table=firmware_text,
                health_table=health_text,
            )
            owned = str(owned_test_root())
            env = {
                "PATH": f"{bin_dir}:/usr/bin:/bin",
                "IBSW_SYSROOT": str(sysroot),
                "LC_ALL": "C",
                "TMPDIR": owned,
                "HTTP_TEST_OWNED_ROOT": owned,
            }

            class LocalBashSession:
                def run(self, command: str, *, stdin: bytes = b"", timeout: float = 60.0) -> ssh.Result:
                    proc = subprocess.run(
                        ["/bin/sh", "-c", command],
                        input=stdin,
                        capture_output=True,
                        env=env,
                        timeout=timeout,
                        check=False,
                    )
                    return ssh.Result(proc.returncode, proc.stdout, proc.stderr, True, 0.05)

            session = LocalBashSession()
            check_bytes = IBSW_CHECK_SH.read_bytes()
            self.assertEqual(check_bytes, (ROOT / "infiniband/bringup/xdr-upgrade/ibsw-check.sh").read_bytes())

            with mock.patch.object(ib, "CHECK_SCRIPT", check_bytes):
                precheck_items = ib.run_check(session, "precheck", str(home_dir), "os.bin")
                verify_items = ib.run_check(session, "verify")
                ladder_items = ib.run_check(session, "ladder")

            self.assertEqual(long_config.encode("utf-8"), precheck_items["config_show"][1])
            self.assertEqual(long_config.encode("utf-8"), verify_items["config_show"][1])
            self.assertEqual(BOOT_ID, ladder_items["boot_id"][1].decode("utf-8").strip())

            device = InventoryDevice("ib-leaf-01", "192.0.2.5", "02:00:00:00:00:01")
            facts = ib.facts_from(verify_items, device)
            self.assertEqual(BOOT_ID, facts.boot_id)
            self.assertEqual("25.02.8008", facts.os_version)
            self.assertEqual(long_config.encode("utf-8"), facts.before_commands)

            fw_parsed = parse_readonly_query_data(facts.firmware_record)
            self.assertEqual("TEXT_DATA_PARSED", fw_parsed.state, fw_parsed.reason)
            fw_fields = dict(fw_parsed.fields)
            self.assertEqual("0ACQF_06.01.008", fw_fields["BIOS"])
            self.assertEqual("CPLD000123_REV0400", fw_fields["CPLD1"])
            self.assertEqual("CPLD000125_REV0400", fw_fields["CPLD3"])

            obs_rows = ib.observation(facts)
            config_row = next(row for row in obs_rows if row["command"] == "nv config show -o commands")
            self.assertEqual(0, config_row["returncode"])
            self.assertTrue(config_row["stream_complete"])
            self.assertEqual(len(long_config.encode("utf-8")), config_row["stdout_bytes"])


class NdrOsCpldUpgradeDirectTests(unittest.TestCase):
    """Direct tests for BUG-11 TARGET_OS_VERSION extraction and optional VRF in OS-CPLD-upgrade.sh."""

    def test_source_defines_top_level_target_os_version_and_removes_hardcoded_vrf_default(self) -> None:
        source = NDR_UPGRADE_SH.read_text(encoding="utf-8")
        self.assertIn('TARGET_OS_VERSION="${TARGET_OS_VERSION:-3.12.2002}"', source)
        self.assertIn('IMAGE="${BASE}/image-X86_64-${TARGET_OS_VERSION}.img"', source)
        self.assertNotIn("ip vrf exec default", source)

    def test_help_flag_returns_zero_without_side_effects_even_after_other_options(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            caller = Path(tmp)
            for argv in (["-h"], ["--help"], ["--yes", "--help"]):
                with self.subTest(argv=argv):
                    res = subprocess.run(
                        ["bash", str(NDR_UPGRADE_SH), *argv],
                        cwd=caller,
                        stdin=subprocess.DEVNULL,
                        text=True,
                        capture_output=True,
                        timeout=10,
                        check=False,
                    )
                    self.assertEqual(0, res.returncode, res.stderr)
                    self.assertIn("usage:", res.stdout.casefold())
                    self.assertIn("--target-os-version", res.stdout)
                    self.assertIn("--vrf", res.stdout)
                    self.assertEqual([], list(caller.iterdir()))

    def test_target_os_version_default_env_cli_and_explicit_image_precedence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ndr_dir = Path(tmp) / "ndr"
            ndr_dir.mkdir(mode=0o700)
            script = _write_exec(ndr_dir / "OS-CPLD-upgrade.sh", NDR_UPGRADE_SH.read_text(encoding="utf-8"))
            (ndr_dir / "IB-switches-IP.log").write_text("192.0.2.10\n", encoding="utf-8")

            # 1) Default TARGET_OS_VERSION (3.12.2002)
            default_img = ndr_dir / "image-X86_64-3.12.2002.img"
            default_img.write_bytes(b"img-default")
            base_env = {k: v for k, v in os.environ.items() if k not in {"TARGET_OS_VERSION", "VRF_NAME"}}
            res_default = subprocess.run(
                ["bash", str(script), "--dry-run"],
                cwd=ndr_dir,
                env=base_env,
                text=True,
                capture_output=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(0, res_default.returncode, res_default.stderr)
            self.assertIn(f"image={default_img}", res_default.stdout)
            self.assertIn("target=192.0.2.10", res_default.stdout)
            default_img.unlink()

            # 2) Environment TARGET_OS_VERSION override
            env_img = ndr_dir / "image-X86_64-3.12.3004.img"
            env_img.write_bytes(b"img-env")
            res_env = subprocess.run(
                ["bash", str(script), "--dry-run"],
                cwd=ndr_dir,
                env={**base_env, "TARGET_OS_VERSION": "3.12.3004"},
                text=True,
                capture_output=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(0, res_env.returncode, res_env.stderr)
            self.assertIn(f"image={env_img}", res_env.stdout)

            # 3) CLI --target-os-version overrides TARGET_OS_VERSION env
            cli_img = ndr_dir / "image-X86_64-3.12.4000.img"
            cli_img.write_bytes(b"img-cli")
            res_cli = subprocess.run(
                ["bash", str(script), "--dry-run", "--target-os-version", "3.12.4000"],
                cwd=ndr_dir,
                env={**base_env, "TARGET_OS_VERSION": "3.12.3004"},
                text=True,
                capture_output=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(0, res_cli.returncode, res_cli.stderr)
            self.assertIn(f"image={cli_img}", res_cli.stdout)

            # 4) Explicit --image overrides --target-os-version default path
            custom_img = ndr_dir / "custom-release.img"
            custom_img.write_bytes(b"img-custom")
            res_explicit = subprocess.run(
                [
                    "bash",
                    str(script),
                    "--dry-run",
                    "--target-os-version",
                    "3.12.9999",
                    "--image",
                    str(custom_img),
                ],
                cwd=ndr_dir,
                env=base_env,
                text=True,
                capture_output=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(0, res_explicit.returncode, res_explicit.stderr)
            self.assertIn(f"image={custom_img}", res_explicit.stdout)
            self.assertFalse((ndr_dir / "mlnxos-upgrade.log").exists())

    def test_rejects_invalid_target_os_version_and_invalid_vrf_names(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            targets = root / "switches.txt"
            targets.write_text("192.0.2.10\n", encoding="utf-8")
            img = root / "image-X86_64-3.12.2002.img"
            img.write_bytes(b"img")

            bad_cases = (
                ["--dry-run", "--switches", str(targets), "--target-os-version", "../escape"],
                ["--dry-run", "--switches", str(targets), "--target-os-version", "-flag"],
                ["--dry-run", "--switches", str(targets), "--target-os-version", ""],
                ["--dry-run", "--switches", str(targets), "--image", str(img), "--vrf", "-bad"],
                ["--dry-run", "--switches", str(targets), "--image", str(img), "--vrf", "mgmt;id"],
                ["--dry-run", "--switches", str(targets), "--image", str(img), "--vrf", "../mgmt"],
            )
            for argv in bad_cases:
                with self.subTest(argv=argv):
                    res = subprocess.run(
                        ["bash", str(NDR_UPGRADE_SH), *argv],
                        cwd=root,
                        text=True,
                        capture_output=True,
                        timeout=10,
                        check=False,
                    )
                    self.assertEqual(2, res.returncode, f"expected rc=2 for {argv}, got {res.returncode}")
                    self.assertFalse((root / "mlnxos-upgrade.log").exists())


class NdrCollectAndUpgradeWorkflowTests(unittest.TestCase):
    """Workflow tests across infiniband/bringup/ndr/data-collect-IB.sh and OS-CPLD-upgrade.sh."""

    def _prepare_ndr_sandbox(self, root: Path) -> tuple[Path, Path, Path, Path, Path]:
        bin_dir = root / "bin"
        ndr_dir = root / "ndr"
        logs_dir = root / "logs"
        bin_dir.mkdir(mode=0o700)
        ndr_dir.mkdir(mode=0o700)
        logs_dir.mkdir(mode=0o700)

        for src, dst_name in (
            (NDR_COLLECT_SH, "data-collect-IB.sh"),
            (NDR_UPGRADE_SH, "OS-CPLD-upgrade.sh"),
        ):
            raw = src.read_text(encoding="utf-8")
            self.assertEqual(1, raw.count(PINNED_PATH), dst_name)
            patched = raw.replace(
                PINNED_PATH,
                f"export PATH={bin_dir}:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n",
                1,
            )
            _write_exec(ndr_dir / dst_name, patched)

        events_file = root / "events.jsonl"
        events_file.write_text("", encoding="utf-8")

        _write_py_stub(
            bin_dir,
            "sshpass",
            f"""
            import json
            import os
            import sys

            assert sys.argv[1] == "-e", sys.argv
            secret = os.environ.get("SSHPASS", "")
            with open({str(events_file)!r}, "a", encoding="utf-8") as fh:
                fh.write(json.dumps({{"tool": "sshpass", "has_env_secret": bool(secret), "cmd": sys.argv[2:]}}) + "\\n")
            os.execvp(sys.argv[2], sys.argv[2:])
            """,
        )
        _write_py_stub(
            bin_dir,
            "scp",
            f"""
            import json
            import os
            import sys

            fail_host = os.environ.get("TEST_FAIL_SCP_HOST", "")
            dest = sys.argv[-1]
            src = sys.argv[-2]
            with open({str(events_file)!r}, "a", encoding="utf-8") as fh:
                fh.write(json.dumps({{"tool": "scp", "src": src, "dest": dest}}) + "\\n")
            if fail_host and ("@" + fail_host + ":") in dest:
                sys.stderr.write("scp simulated failure\\n")
                sys.exit(1)
            sys.exit(0)
            """,
        )
        _write_py_stub(
            bin_dir,
            "ssh",
            f"""
            import json
            import sys

            argv = sys.argv[1:]
            cli_idx = argv.index("cli")
            target = argv[cli_idx - 1]
            commands = argv[cli_idx + 1:]
            with open({str(events_file)!r}, "a", encoding="utf-8") as fh:
                fh.write(json.dumps({{"tool": "ssh", "target": target, "commands": commands}}) + "\\n")
            print("OK " + target + " " + ";".join(commands))
            """,
        )
        _write_py_stub(
            bin_dir,
            "ip",
            f"""
            import json
            import os
            import sys

            argv = sys.argv[1:]
            with open({str(events_file)!r}, "a", encoding="utf-8") as fh:
                fh.write(json.dumps({{"tool": "ip", "argv": argv}}) + "\\n")
            if os.environ.get("TEST_FORBID_IP_VRF") == "1":
                sys.stderr.write("RTNETLINK answers: Operation not permitted\\n")
                sys.exit(255)
            assert argv[:2] == ["vrf", "exec"] and len(argv) >= 4, argv
            os.execvp(argv[3], argv[3:])
            """,
        )
        cpld_tool = _write_py_stub(
            ndr_dir,
            "updateswitchcpld",
            f"""
            import json
            import sys

            stdin_text = sys.stdin.read()
            with open({str(events_file)!r}, "a", encoding="utf-8") as fh:
                fh.write(json.dumps({{"tool": "cpld", "stdin": stdin_text, "argv": sys.argv[1:]}}) + "\\n")
            if stdin_text != "y\\n":
                sys.exit(3)
            sys.exit(0)
            """,
        )
        return ndr_dir, logs_dir, events_file, cpld_tool, bin_dir

    def test_collect_then_upgrade_without_vrf_runs_cpld_directly_and_skips_failed_stage1_switch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ndr_dir, logs_dir, events_file, cpld_tool, _bin = self._prepare_ndr_sandbox(Path(tmp))
            switches = ndr_dir / "IB-switches-IP.log"
            switches.write_text(
                "# NDR leaf switches\n"
                "192.0.2.11\n"
                "192.0.2.11 # duplicate ignored\n"
                "192.0.2.12\n",
                encoding="utf-8",
            )
            target_img = ndr_dir / "image-X86_64-3.12.3004.img"
            target_img.write_bytes(b"synthetic-mlnxos-3.12.3004")

            env = {
                k: v
                for k, v in os.environ.items()
                if k not in {"TARGET_OS_VERSION", "VRF_NAME", "SSHPASS"}
            }
            env["IB_SWITCH_PASSWORD"] = SAFE_TEST_SECRET
            env["TEST_FORBID_IP_VRF"] = "1"
            env["TEST_FAIL_SCP_HOST"] = "192.0.2.12"

            # Step 1: Read-only pre-upgrade collection via data-collect-IB.sh
            show_log = logs_dir / "IB-SW-show.log"
            err_log = logs_dir / "error-show.log"
            collect_res = subprocess.run(
                [
                    "bash",
                    str(ndr_dir / "data-collect-IB.sh"),
                    "--switches",
                    str(switches),
                    "--output",
                    str(show_log),
                    "--error-output",
                    str(err_log),
                ],
                cwd=ndr_dir,
                env=env,
                text=True,
                capture_output=True,
                timeout=20,
                check=False,
            )
            self.assertEqual(0, collect_res.returncode, err_log.read_text(encoding="utf-8"))
            self.assertIn("Collecting MLNX-OS info of switch 192.0.2.11", show_log.read_text(encoding="utf-8"))
            self.assertIn("Collecting MLNX-OS info of switch 192.0.2.12", show_log.read_text(encoding="utf-8"))

            events_file.write_text("", encoding="utf-8")

            # Step 2: Upgrade via OS-CPLD-upgrade.sh without --vrf (ip vrf forbidden on host)
            upg_log = logs_dir / "mlnxos-upgrade.log"
            upg_res = subprocess.run(
                [
                    "bash",
                    str(ndr_dir / "OS-CPLD-upgrade.sh"),
                    "--yes",
                    "--target-os-version",
                    "3.12.3004",
                    "--wait",
                    "0",
                    "--log",
                    str(upg_log),
                ],
                cwd=ndr_dir,
                env=env,
                text=True,
                capture_output=True,
                timeout=20,
                check=False,
            )
            # 192.0.2.12 failed SCP so overall returncode is 1, while 192.0.2.11 completed OS + CPLD without VRF!
            self.assertEqual(1, upg_res.returncode)
            events = [json.loads(line) for line in events_file.read_text(encoding="utf-8").splitlines() if line]
            ip_events = [e for e in events if e["tool"] == "ip"]
            self.assertEqual([], ip_events, "default VRF mode must not invoke 'ip vrf exec'")

            scp_events = [e for e in events if e["tool"] == "scp"]
            self.assertEqual(
                [
                    "admin@192.0.2.11:/var/opt/tms/images/image-X86_64-3.12.3004.img",
                    "admin@192.0.2.12:/var/opt/tms/images/image-X86_64-3.12.3004.img",
                ],
                [e["dest"] for e in scp_events],
            )

            cpld_events = [e for e in events if e["tool"] == "cpld"]
            self.assertEqual(1, len(cpld_events))
            self.assertEqual("y\n", cpld_events[0]["stdin"])
            self.assertEqual(
                [
                    "--managed",
                    "-t",
                    "192.0.2.11",
                    "-u",
                    "admin",
                    "-p",
                    SAFE_TEST_SECRET,
                    "--os",
                    "mlnx-os",
                    "--verbose",
                    "--debug",
                ],
                cpld_events[0]["argv"],
            )
            self.assertIn("ERROR: 192.0.2.12 image upload failed", upg_log.read_text(encoding="utf-8"))
            self.assertNotIn("CPLD update failed", upg_log.read_text(encoding="utf-8"))
            self.assertNotEqual("", str(cpld_tool))

    def test_upgrade_with_vrf_cli_or_env_wraps_cpld_stage_in_ip_vrf_exec(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ndr_dir, logs_dir, events_file, cpld_tool, _bin = self._prepare_ndr_sandbox(Path(tmp))
            (ndr_dir / "IB-switches-IP.log").write_text("192.0.2.11\n", encoding="utf-8")
            (ndr_dir / "image-X86_64-3.12.3004.img").write_bytes(b"synthetic-mlnxos-3.12.3004")

            for label, extra_argv, extra_env, expected_vrf in (
                ("cli_vrf", ["--vrf", "mgmt"], {}, "mgmt"),
                ("env_vrf", [], {"VRF_NAME": "oob_vrf"}, "oob_vrf"),
            ):
                with self.subTest(mode=label):
                    events_file.write_text("", encoding="utf-8")
                    env = {
                        k: v
                        for k, v in os.environ.items()
                        if k not in {"TARGET_OS_VERSION", "VRF_NAME", "SSHPASS", "TEST_FORBID_IP_VRF", "TEST_FAIL_SCP_HOST"}
                    }
                    env["IB_SWITCH_PASSWORD"] = SAFE_TEST_SECRET
                    env["TARGET_OS_VERSION"] = "3.12.3004"
                    env.update(extra_env)

                    upg_log = logs_dir / f"upgrade-{label}.log"
                    res = subprocess.run(
                        [
                            "bash",
                            str(ndr_dir / "OS-CPLD-upgrade.sh"),
                            "--yes",
                            "--wait",
                            "0",
                            "--log",
                            str(upg_log),
                            *extra_argv,
                        ],
                        cwd=ndr_dir,
                        env=env,
                        text=True,
                        capture_output=True,
                        timeout=20,
                        check=False,
                    )
                    self.assertEqual(
                        0,
                        res.returncode,
                        upg_log.read_text(encoding="utf-8") if upg_log.exists() else res.stderr,
                    )
                    events = [json.loads(line) for line in events_file.read_text(encoding="utf-8").splitlines() if line]
                    ip_events = [e for e in events if e["tool"] == "ip"]
                    cpld_events = [e for e in events if e["tool"] == "cpld"]
                    self.assertEqual(1, len(ip_events))
                    self.assertEqual(
                        ["vrf", "exec", expected_vrf, str(cpld_tool)],
                        ip_events[0]["argv"][:4],
                    )
                    self.assertEqual(1, len(cpld_events))


if __name__ == "__main__":
    unittest.main()
