#!/usr/bin/env python3
"""WT-1D regressions: C210 control no-store, C232 HTTP-only reverse stop/disable, and C218 loopback control."""

from __future__ import annotations

import ast
import base64
from contextlib import ExitStack, contextmanager, redirect_stderr, redirect_stdout
import hashlib
import http.client
from importlib.machinery import SourceFileLoader
import importlib.util
import io
import os
from pathlib import Path
import re
import socket
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import unittest
from unittest import mock

from test_cases import test_apache_publication_boundary as APACHE
from test_cases import test_req8_public_cli_help_contract as CLI_HELP
from test_cases.module_loader import load_script


ROOT = Path(__file__).resolve().parents[1]
PROXY_PATH = ROOT / "tools/monitor-loopback-proxy.py"
PROXY = load_script("wt1d_monitor_loopback_proxy", PROXY_PATH)
LOAD = load_script("wt1d_day0_load", ROOT / "DAY0-Prepare/11-load.py")
CONTRACT = load_script("wt1d_project_contract", ROOT / "tools/project_contract.py")

EXPECTED_BOUNDARY_SHA256 = (
    "bc1cf579eeb4ce61012a0848353192cc06cb9a52cb4666e0556cc0d87106a1d9"
)
OLD_BOUNDARY_SHA256 = (
    "616629333ac16e4bc0c076a499d98864959372b5a24bee3c0d4257c1aa9d15fb"
)
NO_STORE_DIRECTIVE = 'Header always set Cache-Control "no-store"'

EXPECTED_NO_STORE_POLICY = """\
# Managed by http/infra/infra-setup.sh.  Keep the marker and bytes stable:
# DAY0 load verifies this exact policy before Apache can be started.
# HTTP-ZTP-PUBLIC-BOUNDARY-V2

# Direct URLs remain usable, but Apache must not enumerate DocumentRoot.
<Directory "/var/www/html">
    Options -Indexes

    <FilesMatch "(?i)\\.(?:py|pyc|pyo|cgi|log)$">
        Require all denied
    </FilesMatch>

    <FilesMatch "(?i)(?:manifest|current-release\\.json|\\.setup_manifest|\\.ztp-prefix-publication\\.json|\\.deployment\\.lock)">
        Require all denied
    </FilesMatch>

    <FilesMatch "(?i)(?:01-global\\.yaml|02-devices_config\\.csv|02-dhcp-subnet_config\\.csv|dhcpd(?:_[^/]*)?\\.(?:conf|hosts)|p2p-air\\.json)">
        Require all denied
    </FilesMatch>
</Directory>

# The Monitor landing page is the browser authentication entry point.  The
# browser reuses this Basic-auth protection space for subsequent control calls,
# while Apache still authenticates every request server-side.
<Directory "/var/www/html/monitor">
    <Files "monitor.html">
        AuthType Basic
        AuthName "HTTP ZTP Monitor Control"
        AuthBasicProvider file
        AuthUserFile /etc/http-ztp/control-users.htpasswd
        Require user nvis cumulus
        Header always set Cache-Control "no-store"
    </Files>
</Directory>

# Bind both canonical and compatibility URLs to the same three exact CGI
# filesystem targets.  Anchors plus AcceptPathInfo Off reject suffix paths.
ScriptAliasMatch "^/monitor/control/ztp-monitor$" "/usr/lib/cgi-bin/ztp-monitor-control"
ScriptAliasMatch "^/monitor/control/switch-collection$" "/usr/lib/cgi-bin/switch-collection-control"
ScriptAliasMatch "^/monitor/control/manual-ztp$" "/usr/lib/cgi-bin/manual-ztp-control"

<Directory "/usr/lib/cgi-bin">
    <FilesMatch "^(?:ztp-monitor-control|switch-collection-control|manual-ztp-control)$">
        AuthType Basic
        AuthName "HTTP ZTP Monitor Control"
        AuthBasicProvider file
        AuthUserFile /etc/http-ztp/control-users.htpasswd
        Require user nvis cumulus
        SetEnv CONTROL_REQUIRE_AUTH 1
        AcceptPathInfo Off
        Header always set Cache-Control "no-store"
    </FilesMatch>
</Directory>

# Authenticate the canonical and legacy URL spaces as well as their rejected
# PATH_INFO variants, so an invalid suffix can never bypass the challenge.
<LocationMatch "^/(?:monitor/control/(?:ztp-monitor|switch-collection|manual-ztp)|cgi-bin/(?:ztp-monitor-control|switch-collection-control|manual-ztp-control))(?:/.*)?$">
    AuthType Basic
    AuthName "HTTP ZTP Monitor Control"
    AuthBasicProvider file
    AuthUserFile /etc/http-ztp/control-users.htpasswd
    Require user nvis cumulus
    SetEnv CONTROL_REQUIRE_AUTH 1
    AcceptPathInfo Off
    Header always set Cache-Control "no-store"
</LocationMatch>

# Protect the real filesystem targets even when another URL maps to them.
<DirectoryMatch "^/var/www/html/(?:DAY0-Prepare|monitor/status|ztp/(?:status|backup|optimize)|ztp/config/(?:isc-dhcp-server|cumulus/template|nvos/template))(?:/|$)">
    Require all denied
</DirectoryMatch>

# URL-space rules cover setup aliases and arbitrary ztp_url_prefix links.  A
# segment match is deliberate: infra does not know the selected prefix.
<LocationMatch "(?i)(?:^|/)(?:DAY0-Prepare|status|backup|optimize|monitor/ztp-status|config/(?:isc-dhcp-server|cumulus/template|nvos/template))(?:/|$)">
    Require all denied
</LocationMatch>

# Deny executable source and logs even if a future symlink publishes one
# outside the protected directory prefixes.
<LocationMatch "(?i)(?:^|/)[^/]*\\.(?:py|pyc|pyo|cgi|log)(?:/|$)">
    Require all denied
</LocationMatch>

# Release manifests and host-local deployment state are never public assets.
<LocationMatch "(?i)(?:^|/)(?:[^/]*manifest[^/]*|current-release\\.json|\\.setup_manifest|\\.ztp-prefix-publication\\.json|\\.deployment\\.lock)(?:/|$)">
    Require all denied
</LocationMatch>

# Protect declarative inputs and DHCP runtime files wherever they are linked.
<LocationMatch "(?i)(?:^|/)(?:01-global\\.yaml|02-devices_config\\.csv|02-dhcp-subnet_config\\.csv|dhcpd(?:_[^/]*)?\\.(?:conf|hosts)|p2p-air\\.json)(?:/|$)">
    Require all denied
</LocationMatch>
"""


def _load_cgi(filename: str):
    name = "wt1d_cgi_" + filename.replace("-", "_").replace(".", "_")
    loader = SourceFileLoader(name, str(ROOT / "monitor" / filename))
    spec = importlib.util.spec_from_loader(name, loader)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    previous = sys.modules.get(name)
    sys.modules[name] = module
    try:
        spec.loader.exec_module(module)
    finally:
        if previous is None:
            sys.modules.pop(name, None)
        else:
            sys.modules[name] = previous
    return module


def _control_blocks(config: str):
    page = re.search(r'<Files "monitor.html">\n(.*?)</Files>', config, re.S)
    files = re.search(
        r'<FilesMatch "\^\(\?:ztp-monitor-control\|switch-collection-control\|manual-ztp-control\)\$">\n(.*?)</FilesMatch>',
        config,
        re.S,
    )
    urls = re.search(
        r'<LocationMatch "([^"\n]*monitor/control[^"\n]*cgi-bin[^"\n]*)">\n(.*?)</LocationMatch>',
        config,
        re.S,
    )
    if page is None or files is None or urls is None:
        raise AssertionError("exact three Control scopes missing")
    return page.group(1), files.group(1), urls.group(2), urls.group(1)


class _StatefulSystemdHarness:
    """Deterministic stateful systemd unit simulator for C232 workflow tests."""

    def __init__(self, initial: dict[str, dict[str, object]]) -> None:
        self.units: dict[str, dict[str, object]] = {
            name: dict(values) for name, values in initial.items()
        }
        self.mutations: list[tuple[str, str]] = []
        self.fail_on: dict[tuple[str, str], Exception] = {}

    def subprocess_runner(self, command, **_kwargs):
        argv = [Path(str(command[0])).name, *[str(item) for item in command[1:]]]
        if argv[:4] == [
            "systemctl",
            "show",
            "--all",
            "--no-pager",
        ]:
            unit = argv[-1].removesuffix(".service")
            state = self.units.get(unit)
            if state is None or state.get("load_state") == "not-found":
                stdout = (
                    "LoadState=not-found\nActiveState=inactive\nSubState=dead\n"
                    "MainPID=0\nControlPID=0\nJob=\n"
                )
            else:
                active = bool(state.get("active"))
                stdout = (
                    f"LoadState={state.get('load_state', 'loaded')}\n"
                    f"ActiveState={'active' if active else 'inactive'}\n"
                    f"SubState={'running' if active else 'dead'}\n"
                    f"MainPID={'4242' if active else '0'}\n"
                    f"ControlPID=0\n"
                    f"Job={state.get('job', '')}\n"
                )
            return subprocess.CompletedProcess(command, 0, stdout=stdout, stderr="")
        normalized = [item for item in argv if item != "--quiet"]
        if len(normalized) == 3 and normalized[:2] == ["systemctl", "is-active"]:
            unit = normalized[2].removesuffix(".service")
            active = bool(self.units.get(unit, {}).get("active"))
            return subprocess.CompletedProcess(
                command,
                0 if active else 3,
                stdout="active\n" if active else "inactive\n",
                stderr="",
            )
        if len(normalized) == 3 and normalized[:2] == ["systemctl", "is-enabled"]:
            unit = normalized[2].removesuffix(".service")
            enabled = bool(self.units.get(unit, {}).get("enabled"))
            return subprocess.CompletedProcess(
                command,
                0 if enabled else 1,
                stdout="enabled\n" if enabled else "disabled\n",
                stderr="",
            )
        raise AssertionError(f"unexpected subprocess query: {command!r}")

    def run_command(self, command, dry_run: bool = False):
        argv = [str(item) for item in command]
        if dry_run:
            self.mutations.append(("dry-run", " ".join(argv)))
            return
        if argv[:3] == ["systemctl", "enable", "--now"] and len(argv) == 4:
            unit = argv[3]
            self.mutations.append(("enable-now", unit))
            if ("enable-now", unit) in self.fail_on:
                raise self.fail_on[("enable-now", unit)]
            self.units[unit]["active"] = True
            self.units[unit]["enabled"] = True
            return
        if len(argv) == 3 and argv[0] == "systemctl" and argv[1] in {"stop", "disable", "enable", "restart", "start"}:
            action, unit = argv[1], argv[2]
            self.mutations.append((action, unit))
            if (action, unit) in self.fail_on:
                raise self.fail_on[(action, unit)]
            if action == "stop":
                self.units[unit]["active"] = False
            elif action == "disable":
                self.units[unit]["enabled"] = False
            elif action == "enable":
                self.units[unit]["enabled"] = True
            elif action in {"start", "restart"}:
                self.units[unit]["active"] = True
            return
        if argv and argv[0] == "curl":
            self.mutations.append(("curl", argv[-1]))
            if ("curl", "*") in self.fail_on:
                raise self.fail_on[("curl", "*")]
            return
        raise AssertionError(f"unexpected mutating command: {argv!r}")


@contextmanager
def _running_proxy(exchange, *, config=None):
    proxy_config = config or PROXY.Config("192.0.2.40", "operator@bastion.example", 29789)
    server = PROXY.ProxyServer(proxy_config, ("127.0.0.1", 0), exchange=exchange)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        yield server.server_port
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=3)


class ControlNoStoreHttpctlTests(unittest.TestCase):
    """C210: Cache-Control no-store on all 3 Apache control scopes and SHA-256 parity."""

    def test_independent_policy_digest_and_delta_from_previous_boundary(self) -> None:
        payload = EXPECTED_NO_STORE_POLICY.encode("utf-8")
        self.assertEqual(
            EXPECTED_BOUNDARY_SHA256,
            hashlib.sha256(payload).hexdigest(),
        )
        stripped = (
            EXPECTED_NO_STORE_POLICY.replace(
                '        AcceptPathInfo Off\n        Header always set Cache-Control "no-store"\n',
                "        AcceptPathInfo Off\n",
            ).replace(
                '    AcceptPathInfo Off\n    Header always set Cache-Control "no-store"\n',
                "    AcceptPathInfo Off\n",
            )
        )
        self.assertEqual(
            OLD_BOUNDARY_SHA256,
            hashlib.sha256(stripped.encode("utf-8")).hexdigest(),
        )

    def test_all_three_apache_sources_and_sha_pins_match_byte_for_byte(self) -> None:
        docker_text = APACHE.APACHE_CONFIG.read_text(encoding="utf-8")
        native_text = APACHE.rendered_python_boundary("/srv/http-ztp")

        self.assertEqual(EXPECTED_NO_STORE_POLICY, docker_text)
        self.assertEqual(EXPECTED_BOUNDARY_SHA256, LOAD.APACHE_PUBLIC_BOUNDARY_SHA256)
        self.assertEqual(EXPECTED_BOUNDARY_SHA256, APACHE.APACHE_CONFIG_SHA256)
        self.assertIn("# HTTP-ZTP-PUBLIC-BOUNDARY-V2", native_text)
        self.assertEqual(5, native_text.count(NO_STORE_DIRECTIVE))

        teardown = APACHE.TEARDOWN.read_text(encoding="utf-8")
        self.assertIn("apache/boundary.py", teardown)
        self.assertNotIn(OLD_BOUNDARY_SHA256, teardown)

    def test_both_cgi_filesmatch_and_locationmatch_set_always_no_store(self) -> None:
        for label, config, expected_count in (
            ("docker", APACHE.APACHE_CONFIG.read_text(encoding="utf-8"), 3),
            ("native-boundary", APACHE.rendered_python_boundary("/srv/http-ztp"), 5),
        ):
            with self.subTest(source=label):
                page, files, urls, url_pattern = _control_blocks(config)
                self.assertEqual(expected_count, config.count(NO_STORE_DIRECTIVE))
                for scope_name, block in (
                    ("monitor.html", page),
                    ("cgi-filesmatch", files),
                    ("control-locationmatch", urls),
                ):
                    with self.subTest(scope=scope_name):
                        self.assertEqual(1, block.count(NO_STORE_DIRECTIVE))
                        self.assertIn('AuthName "HTTP ZTP Monitor Control"', block)
                        if label == "docker":
                            self.assertIn("Require user nvis cumulus", block)
                        else:
                            self.assertIn("Require user nvis", block)
                self.assertIn(
                    '        AcceptPathInfo Off\n        Header always set Cache-Control "no-store"\n',
                    files,
                )
                self.assertIn(
                    '    AcceptPathInfo Off\n    Header always set Cache-Control "no-store"\n',
                    urls,
                )
                for endpoint in ("ztp-monitor", "switch-collection", "manual-ztp"):
                    for prefix in (
                        f"/monitor/control/{endpoint}",
                        f"/cgi-bin/{endpoint}-control",
                    ):
                        for suffix in ("", "/", "/extra"):
                            self.assertIsNotNone(re.fullmatch(url_pattern, prefix + suffix))

    def test_load_verifies_new_boundary_and_rejects_missing_no_store_mutation(self) -> None:
        from types import SimpleNamespace

        supervisor = SimpleNamespace(name="supervisor")
        systemd = SimpleNamespace(name="systemd")
        target = EXPECTED_NO_STORE_POLICY.encode("utf-8")
        missing_files = target.replace(
            b'        AcceptPathInfo Off\n        Header always set Cache-Control "no-store"\n',
            b"        AcceptPathInfo Off\n",
        )
        missing_urls = target.replace(
            b'    AcceptPathInfo Off\n    Header always set Cache-Control "no-store"\n',
            b"    AcceptPathInfo Off\n",
        )
        old = missing_files.replace(
            b'    AcceptPathInfo Off\n    Header always set Cache-Control "no-store"\n',
            b"    AcceptPathInfo Off\n",
        )
        native_target = APACHE.rendered_python_boundary(
            LOAD.HTTP_ROOT, ztp_url_prefix="/ztp",
        ).encode("utf-8")
        native_missing_no_store = native_target.replace(
            b'    AcceptPathInfo Off\n    Header always set Cache-Control "no-store"\n',
            b"    AcceptPathInfo Off\n",
        )
        with tempfile.TemporaryDirectory() as directory:
            boundary = Path(directory) / "http-ztp-public-boundary.conf"
            with mock.patch.object(LOAD, "APACHE_PUBLIC_BOUNDARY_CONF", boundary), redirect_stdout(
                io.StringIO()
            ):
                boundary.write_bytes(target)
                LOAD.verify_apache_publication_boundary(runtime_backend=supervisor)
                for label, bad_payload in (
                    ("old-v2", old),
                    ("missing-filesmatch-no-store", missing_files),
                    ("missing-locationmatch-no-store", missing_urls),
                    ("appended-drift", target + b"# drift\n"),
                ):
                    with self.subTest(mutation=label):
                        boundary.write_bytes(bad_payload)
                        with self.assertRaisesRegex(LOAD.LoadError, "不一致"):
                            LOAD.verify_apache_publication_boundary(runtime_backend=supervisor)

                boundary.write_bytes(native_target)
                LOAD.verify_apache_publication_boundary(
                    runtime_backend=systemd, ztp_url_prefix="/ztp",
                )
                for label, bad_payload in (
                    ("docker-static-on-native", target),
                    ("native-missing-locationmatch-no-store", native_missing_no_store),
                    ("native-appended-drift", native_target + b"# drift\n"),
                ):
                    with self.subTest(mutation=label):
                        boundary.write_bytes(bad_payload)
                        with self.assertRaisesRegex(LOAD.LoadError, "不一致"):
                            LOAD.verify_apache_publication_boundary(
                                runtime_backend=systemd, ztp_url_prefix="/ztp",
                            )


class ExplicitHttpOnlyReverseConvergenceTests(unittest.TestCase):
    """C232: explicit Native HTTP-only reverse stop->disable on HEAD failure."""

    @staticmethod
    def _synthetic_pubkey_text() -> str:
        algorithm = b"ssh-ed25519"
        blob = (
            struct.pack(">I", len(algorithm))
            + algorithm
            + struct.pack(">I", 32)
            + b"A" * 32
        )
        return "ssh-ed25519 " + base64.b64encode(blob).decode("ascii") + " synthetic\n"

    @staticmethod
    def _make_settings(
        *,
        http_enabled: bool = True,
        http_address: str | None = "192.0.2.40",
        http_port: int = 80,
        dhcp_enabled: bool = False,
        ztp_enabled: bool = False,
        ztp_prefix: str = "/ztp",
    ):
        return LOAD.GlobalSettings(
            dhcp_enabled=dhcp_enabled,
            dhcp_package="isc-dhcp-server",
            http_enabled=http_enabled,
            http_package="apache2",
            http_root=Path("/var/www/html"),
            ztp_enabled=ztp_enabled,
            ztp_prefix=ztp_prefix,
            ztp_ips={},
            versions={},
            http_port=http_port,
            http_address=http_address,
        )

    def _make_inputs(self, directory: Path, settings) -> object:
        pubkey = directory / "mgmt-server.pub"
        pubkey.write_text(self._synthetic_pubkey_text(), encoding="utf-8")
        pubkey.chmod(0o644)
        subnet_csv = directory / "02-dhcp-subnet_config.csv"
        subnet_csv.write_text(
            "shared_network,subnet,netmask,range_start,range_end,routers,"
            "ztp_service_ip,cumulus_profile,nvos_ztp\n",
            encoding="utf-8",
        )
        subnet_csv.chmod(0o644)
        return LOAD.ProjectInputs(
            global_file=directory / "01-global.yaml",
            devices_file=directory / "02-devices_config.csv",
            subnet_file=subnet_csv,
            p2p_file=directory / "p2p.xlsx",
            device_types=frozenset(),
            pubkeys=(pubkey,),
            settings=settings,
        )

    def test_explicit_http_only_treats_omitted_http_address_as_safe_noop(self) -> None:
        omitted = self._make_settings(http_address=None)
        self.assertFalse(LOAD._explicit_http_only(omitted))

        dhcp_on = self._make_settings(dhcp_enabled=True)
        self.assertFalse(LOAD._explicit_http_only(dhcp_on))

        ztp_on = self._make_settings(ztp_enabled=True)
        self.assertFalse(LOAD._explicit_http_only(ztp_on))

        http_off = self._make_settings(http_enabled=False)
        self.assertFalse(LOAD._explicit_http_only(http_off))

        explicit = self._make_settings(http_address="192.0.2.40", http_port=8080)
        self.assertTrue(LOAD._explicit_http_only(explicit))

        for bad_ip in ("127.0.0.1", "0.0.0.0", "224.0.0.1", "255.255.255.255"):
            with self.subTest(bad_ip=bad_ip):
                invalid = self._make_settings(http_address=bad_ip)
                with self.assertRaises(LOAD.LoadError):
                    LOAD._explicit_http_only(invalid)

    def test_explicit_http_only_head_failure_stops_then_disables_and_never_restores_prior_active_state(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            settings = self._make_settings(http_address="192.0.2.40", http_port=80)
            inputs = self._make_inputs(root, settings)
            harness = _StatefulSystemdHarness({
                "apache2": {"load_state": "loaded", "active": True, "enabled": True},
                "isc-dhcp-server": {"load_state": "loaded", "active": True, "enabled": True},
            })
            harness.fail_on[("curl", "*")] = LOAD.LoadError("HEAD probe HTTP 500")
            backend = LOAD.runtime_backend_from_environment(
                {"HTTP_ZTP_RUNTIME_BACKEND": "systemd"},
                command_runner=harness.subprocess_runner,
            )

            with ExitStack() as stack:
                stack.enter_context(mock.patch.object(LOAD.shutil, "which", return_value="/bin/systemctl"))
                stack.enter_context(mock.patch.object(LOAD, "_run_subprocess", side_effect=harness.subprocess_runner))
                stack.enter_context(mock.patch.object(LOAD, "sudo_command", side_effect=lambda *args: list(args)))
                stack.enter_context(mock.patch.object(LOAD, "run", side_effect=harness.run_command))
                stack.enter_context(mock.patch.object(LOAD, "ensure_ztp_url_network_ready"))
                restore_spy = stack.enter_context(
                    mock.patch.object(
                        LOAD,
                        "restore_service_states",
                        side_effect=AssertionError("must never restore unauthorized prior state"),
                    )
                )
                with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                    with self.assertRaisesRegex(LOAD.LoadError, "HEAD probe HTTP 500"):
                        LOAD.start_services(
                            inputs,
                            {},
                            False,
                            runtime_backend=backend,
                        )
                restore_spy.assert_not_called()

            self.assertEqual(
                [
                    ("stop", "isc-dhcp-server"),
                    ("disable", "isc-dhcp-server"),
                    ("curl", "http://192.0.2.40/ztp/config/publickey/mgmt-server.pub"),
                    ("stop", "apache2"),
                    ("disable", "apache2"),
                ],
                harness.mutations,
            )
            self.assertFalse(harness.units["apache2"]["active"])
            self.assertFalse(harness.units["apache2"]["enabled"])
            self.assertFalse(harness.units["isc-dhcp-server"]["active"])
            self.assertFalse(harness.units["isc-dhcp-server"]["enabled"])

    def test_converge_native_http_only_services_orders_stops_before_disables_for_both_units(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            settings = self._make_settings(http_address="192.0.2.40", http_port=80)
            inputs = self._make_inputs(root, settings)
            harness = _StatefulSystemdHarness({
                "apache2": {"load_state": "loaded", "active": True, "enabled": True},
                "isc-dhcp-server": {"load_state": "loaded", "active": True, "enabled": True},
            })
            backend = LOAD.runtime_backend_from_environment(
                {"HTTP_ZTP_RUNTIME_BACKEND": "systemd"},
                command_runner=harness.subprocess_runner,
            )
            with ExitStack() as stack:
                stack.enter_context(mock.patch.object(LOAD.shutil, "which", return_value="/bin/systemctl"))
                stack.enter_context(mock.patch.object(LOAD, "_run_subprocess", side_effect=harness.subprocess_runner))
                stack.enter_context(mock.patch.object(LOAD, "sudo_command", side_effect=lambda *args: list(args)))
                stack.enter_context(mock.patch.object(LOAD, "run", side_effect=harness.run_command))
                LOAD._converge_native_http_only_services(
                    inputs,
                    runtime_backend=backend,
                    disable_apache=True,
                )
            self.assertEqual(
                [
                    ("stop", "isc-dhcp-server"),
                    ("stop", "apache2"),
                    ("disable", "isc-dhcp-server"),
                    ("disable", "apache2"),
                ],
                harness.mutations,
            )

    def test_explicit_http_only_absent_isc_unit_and_non_systemd_fallback_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            settings = self._make_settings(http_address="198.51.100.25", http_port=8080)
            inputs = self._make_inputs(root, settings)
            harness = _StatefulSystemdHarness({
                "apache2": {"load_state": "loaded", "active": False, "enabled": False},
                "isc-dhcp-server": {"load_state": "not-found", "active": False, "enabled": False},
            })
            backend = LOAD.runtime_backend_from_environment(
                {"HTTP_ZTP_RUNTIME_BACKEND": "systemd"},
                command_runner=harness.subprocess_runner,
            )
            with ExitStack() as stack:
                stack.enter_context(mock.patch.object(LOAD.shutil, "which", return_value="/bin/systemctl"))
                stack.enter_context(mock.patch.object(LOAD, "_run_subprocess", side_effect=harness.subprocess_runner))
                stack.enter_context(mock.patch.object(LOAD, "sudo_command", side_effect=lambda *args: list(args)))
                stack.enter_context(mock.patch.object(LOAD, "run", side_effect=harness.run_command))
                stack.enter_context(mock.patch.object(LOAD, "ensure_ztp_url_network_ready"))
                with redirect_stdout(io.StringIO()):
                    LOAD.start_services(inputs, {}, False, runtime_backend=backend)
            self.assertEqual(
                [
                    ("enable-now", "apache2"),
                    ("curl", "http://198.51.100.25:8080/ztp/config/publickey/mgmt-server.pub"),
                ],
                harness.mutations,
            )

            # Also verify non-SystemdRuntimeBackend fallback branch in start_services
            recorded: list[tuple[str, str]] = []

            class CustomNativeBackend:
                name = "systemd"

            with ExitStack() as stack:
                stack.enter_context(mock.patch.object(LOAD, "ensure_ztp_url_network_ready"))
                stack.enter_context(
                    mock.patch.object(
                        LOAD,
                        "snapshot_service_states",
                        return_value={
                            "apache2": LOAD.ServiceRuntimeState(enabled=True, active=True),
                            "isc-dhcp-server": LOAD.ServiceRuntimeState(enabled=True, active=True),
                        },
                    )
                )
                stack.enter_context(mock.patch.object(LOAD, "sudo_command", side_effect=lambda *args: list(args)))
                stack.enter_context(
                    mock.patch.object(
                        LOAD,
                        "run",
                        side_effect=lambda cmd, dry_run=False: recorded.append((cmd[1], cmd[-1])),
                    )
                )
                stack.enter_context(
                    mock.patch.object(
                        LOAD,
                        "verify_http_publication",
                        side_effect=LOAD.LoadError("HEAD failed"),
                    )
                )
                restore_spy = stack.enter_context(mock.patch.object(LOAD, "restore_service_states"))
                with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                    with self.assertRaisesRegex(LOAD.LoadError, "HEAD failed"):
                        LOAD.start_services(
                            inputs,
                            {},
                            False,
                            runtime_backend=CustomNativeBackend(),
                        )
                restore_spy.assert_not_called()
            self.assertEqual(
                [
                    ("stop", "isc-dhcp-server"),
                    ("disable", "isc-dhcp-server"),
                    ("stop", "apache2"),
                    ("stop", "isc-dhcp-server"),
                    ("disable", "apache2"),
                    ("disable", "isc-dhcp-server"),
                ],
                recorded,
            )


class LoopbackControlGuardAndProxyTests(unittest.TestCase):
    """C218: literal 127.0.0.1 CGI control guard and tools/monitor-loopback-proxy.py."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.manual_cgi = _load_cgi("manual-ztp-control.cgi")
        cls.switch_cgi = _load_cgi("switch-collection-control.cgi")
        cls.ztp_cgi = _load_cgi("ztp-monitor-control.cgi")
        cls.cgis = (
            (cls.manual_cgi, "manual-ztp", "ManualZTPControl"),
            (cls.switch_cgi, "switch-collection", "SwitchCollectionControl"),
            (cls.ztp_cgi, "ztp-monitor", "ZTPMonitorControl"),
        )

    def test_all_three_cgis_accept_literal_127_0_0_1_same_origin_and_service_ip(self) -> None:
        for cgi, name, _xrw in self.cgis:
            for backend_port in ("80", "8080"):
                service_hosts = (
                    ("192.0.2.40", "192.0.2.40:80")
                    if backend_port == "80"
                    else ("192.0.2.40:8080",)
                )
                service_origins = (
                    ("http://192.0.2.40", "http://192.0.2.40:80")
                    if backend_port == "80"
                    else ("http://192.0.2.40:8080",)
                )
                for host in service_hosts:
                    for origin in service_origins:
                        with self.subTest(cgi=name, backend=backend_port, host=host, origin=origin), mock.patch.dict(
                            cgi.os.environ,
                            {
                                "SERVER_ADDR": "192.0.2.40",
                                "SERVER_PORT": backend_port,
                                "CONTROL_SERVICE_PORT": backend_port,
                                "REQUEST_SCHEME": "http",
                                "HTTPS": "off",
                                "HTTP_HOST": host,
                                "HTTP_ORIGIN": origin,
                                "HTTP_SEC_FETCH_SITE": "same-origin",
                            },
                            clear=True,
                        ):
                            self.assertEqual((True, ""), cgi.post_control_guard())

                for local_port in ("1", "80", "8080", "8088", "49157", "65535"):
                    hosts = (
                        ("127.0.0.1", "127.0.0.1:80")
                        if local_port == "80"
                        else (f"127.0.0.1:{local_port}",)
                    )
                    origins = (
                        ("http://127.0.0.1", "http://127.0.0.1:80")
                        if local_port == "80"
                        else (f"http://127.0.0.1:{local_port}",)
                    )
                    for host in hosts:
                        for origin in origins:
                            with self.subTest(
                                cgi=name, backend=backend_port, host=host, origin=origin
                            ), mock.patch.dict(
                                cgi.os.environ,
                                {
                                    "SERVER_ADDR": "192.0.2.40",
                                    "SERVER_PORT": backend_port,
                                    "CONTROL_SERVICE_PORT": backend_port,
                                    "REQUEST_SCHEME": "http",
                                    "HTTPS": "off",
                                    "HTTP_HOST": host,
                                    "HTTP_ORIGIN": origin,
                                    "HTTP_SEC_FETCH_SITE": "same-origin",
                                },
                                clear=True,
                            ):
                                self.assertEqual((True, ""), cgi.post_control_guard())

    def test_all_three_cgis_reject_non_literal_loopback_bad_ports_and_cross_origin(self) -> None:
        base = {
            "SERVER_ADDR": "192.0.2.40",
            "SERVER_PORT": "80",
            "CONTROL_SERVICE_PORT": "80",
            "REQUEST_SCHEME": "http",
            "HTTPS": "off",
            "HTTP_HOST": "127.0.0.1:8088",
            "HTTP_ORIGIN": "http://127.0.0.1:8088",
            "HTTP_SEC_FETCH_SITE": "same-origin",
        }
        invalid_hosts = (
            "localhost:8088",
            "localhost",
            "[::1]:8088",
            "[::1]",
            "127.0.0.2:8088",
            "127.0.0.2",
            "127.0.0.1:0",
            "127.0.0.1:08088",
            "127.0.0.1:65536",
            "127.0.0.1:-1",
            "127.0.0.1:",
            "127.0.0.1:http",
            "127.0.0.1:8088 ",
            "user@127.0.0.1:8088",
            "127.0.0.1:8088/path",
        )
        overrides = [
            (f"host={value}", {"HTTP_HOST": value, "HTTP_ORIGIN": f"http://{value}"})
            for value in invalid_hosts
        ] + [
            ("cross-port-origin", {"HTTP_ORIGIN": "http://127.0.0.1:9999"}),
            ("default-port-origin-on-8088", {"HTTP_ORIGIN": "http://127.0.0.1"}),
            ("service-origin-on-loopback-host", {"HTTP_ORIGIN": "http://192.0.2.40"}),
            ("loopback-origin-on-service-host", {"HTTP_HOST": "192.0.2.40", "HTTP_ORIGIN": "http://127.0.0.1:8088"}),
            ("https-origin", {"HTTP_ORIGIN": "https://127.0.0.1:8088"}),
            ("null-origin", {"HTTP_ORIGIN": "null"}),
            ("empty-origin", {"HTTP_ORIGIN": ""}),
            ("cross-site-fetch", {"HTTP_SEC_FETCH_SITE": "cross-site"}),
            ("backend-port-mismatch", {"SERVER_PORT": "8080"}),
            (
                "forwarded-header-spoof",
                {
                    "HTTP_HOST": "evil.example",
                    "HTTP_ORIGIN": "http://evil.example",
                    "HTTP_X_FORWARDED_HOST": "127.0.0.1:8088",
                    "HTTP_X_FORWARDED_PROTO": "http",
                    "HTTP_FORWARDED": "host=127.0.0.1:8088;proto=http",
                },
            ),
        ]
        for cgi, name, _xrw in self.cgis:
            for label, patch_values in overrides:
                with self.subTest(cgi=name, case=label), mock.patch.dict(
                    cgi.os.environ, {**base, **patch_values}, clear=True
                ):
                    allowed, _reason = cgi.post_control_guard()
                    self.assertFalse(allowed)

    def test_cgi_main_enforces_basic_auth_route_and_xhr_before_body_on_loopback_post(self) -> None:
        class UnreadableStdin:
            def read(self, *_args):
                raise AssertionError("stdin read before guard rejection")

        for cgi, route, xrw in self.cgis:
            base = {
                "REQUEST_METHOD": "POST",
                "CONTROL_REQUIRE_AUTH": "1",
                "AUTH_TYPE": "Basic",
                "REMOTE_USER": "nvis",
                "PATH_INFO": "",
                "SCRIPT_NAME": f"/monitor/control/{route}",
                "HTTP_X_REQUESTED_WITH": xrw,
                "SERVER_ADDR": "192.0.2.40",
                "SERVER_PORT": "80",
                "CONTROL_SERVICE_PORT": "80",
                "REQUEST_SCHEME": "http",
                "HTTPS": "off",
                "HTTP_HOST": "127.0.0.1:8088",
                "HTTP_ORIGIN": "http://127.0.0.1:8088",
                "HTTP_SEC_FETCH_SITE": "same-origin",
            }
            for bad_case in (
                {"HTTP_X_REQUESTED_WITH": ""},
                {"HTTP_X_REQUESTED_WITH": "WrongHeader"},
                {"CONTROL_REQUIRE_AUTH": "0"},
                {"AUTH_TYPE": "Bearer"},
                {"REMOTE_USER": "intruder"},
                {"PATH_INFO": "/suffix"},
                {"SCRIPT_NAME": "/cgi-bin/unlisted"},
                {"HTTP_HOST": "localhost:8088", "HTTP_ORIGIN": "http://localhost:8088"},
                {"HTTP_ORIGIN": "http://127.0.0.1:9999"},
            ):
                with self.subTest(route=route, override=bad_case), ExitStack() as stack:
                    stack.enter_context(mock.patch.dict(cgi.os.environ, {**base, **bad_case}, clear=True))
                    stack.enter_context(mock.patch.object(sys, "stdin", UnreadableStdin()))
                    stack.enter_context(
                        mock.patch.object(
                            cgi, "process_state", side_effect=AssertionError("state read before guard")
                        )
                    )
                    if cgi is self.ztp_cgi:
                        stack.enter_context(mock.patch.object(cgi, "control_auth_status", return_value=False))
                    respond = stack.enter_context(mock.patch.object(cgi, "respond"))
                    cgi.main()
                    self.assertEqual(1, respond.call_count)
                    self.assertEqual("403 Forbidden", respond.call_args.args[1])

    def test_proxy_cli_help_permissions_and_non_loopback_bind_refusal(self) -> None:
        mode = stat.S_IMODE(PROXY_PATH.lstat().st_mode)
        self.assertEqual(0o755, mode)
        source = PROXY_PATH.read_text(encoding="utf-8")
        self.assertEqual(
            [],
            CLI_HELP.PublicCliHelpContractTests._missing_public_help(source),
        )
        helper = CLI_HELP.PublicCliHelpContractTests("test_public_argparse_catalog_negative_control")
        helper.assert_described_options(
            "tools/monitor-loopback-proxy.py",
            [],
            (
                "--service-ip",
                "--bastion",
                "--ssh-port",
                "--service-port",
                "--listen-host",
                "--listen-port",
            ),
        )

        for bad_host in ("0.0.0.0", "localhost", "::1", "127.0.0.2", "192.0.2.40"):
            with self.subTest(listen_host=bad_host):
                with self.assertRaises(ValueError):
                    PROXY.Config("192.0.2.40", "operator@bastion.example", listen_host=bad_host)
                valid_cfg = PROXY.Config("192.0.2.40", "operator@bastion.example")
                with self.assertRaises(ValueError):
                    PROXY.ProxyServer(valid_cfg, (bad_host, 0))

        for service_ip, bastion, ssh_port, service_port in (
            ("127.0.0.1", "operator@bastion.example", 22, 80),
            ("0.0.0.0", "operator@bastion.example", 22, 80),
            ("224.0.0.1", "operator@bastion.example", 22, 80),
            ("255.255.255.255", "operator@bastion.example", 22, 80),
            ("192.0.2.40", "-oProxyCommand=bad", 22, 80),
            ("192.0.2.40", "operator@bastion.example;id", 22, 80),
            ("192.0.2.40", "operator@bastion.example", 0, 80),
            ("192.0.2.40", "operator@bastion.example", 22, 65536),
        ):
            with self.subTest(service=service_ip, bastion=bastion, ssh=ssh_port, svc=service_port):
                with self.assertRaises(ValueError):
                    PROXY.Config(service_ip, bastion, ssh_port=ssh_port, service_port=service_port)

    def test_proxy_header_rewriting_forbidden_headers_and_route_restrictions(self) -> None:
        auth_token = "Basic " + base64.b64encode(b"nvis:placeholder").decode("ascii")
        post_headers = [
            ("Host", "127.0.0.1:8080"),
            ("Origin", "http://127.0.0.1:8080"),
            ("Sec-Fetch-Site", "same-origin"),
            ("X-Requested-With", "ManualZTPControl"),
            ("Content-Type", "application/x-www-form-urlencoded;charset=UTF-8"),
            ("Content-Length", "14"),
            ("Connection", "keep-alive"),
            ("Authorization", auth_token),
        ]
        for target in ("/monitor/control/manual-ztp", "/cgi-bin/manual-ztp-control"):
            fields, size = PROXY.validate_request("POST", target, post_headers)
            self.assertEqual(14, size)
            for service_port, expected_host in ((80, "192.0.2.40"), (8080, "192.0.2.40:8080")):
                cfg = PROXY.Config(
                    "192.0.2.40",
                    "operator@bastion.example",
                    ssh_port=29789,
                    service_port=service_port,
                )
                wire = PROXY.upstream_request(cfg, "POST", target, fields, b"action=preview")
                self.assertIn(f"Host: {expected_host}\r\n".encode("ascii"), wire)
                self.assertIn(f"Origin: http://{expected_host}\r\n".encode("ascii"), wire)
                self.assertIn(b"Connection: close\r\n", wire)
                self.assertNotIn(b"keep-alive", wire)
                self.assertNotIn(b"127.0.0.1", wire)
                argv = cfg.ssh_argv()
                self.assertEqual("/usr/bin/ssh", argv[0])
                self.assertEqual(
                    ["-W", f"192.0.2.40:{service_port}", "operator@bastion.example"],
                    argv[-3:],
                )

        for forbidden_header in (
            ("X-Forwarded-For", "198.51.100.9"),
            ("X-Forwarded-Host", "192.0.2.40"),
            ("X-Forwarded-Proto", "https"),
            ("X-Real-IP", "198.51.100.9"),
            ("Forwarded", "for=198.51.100.9;host=192.0.2.40"),
            ("Transfer-Encoding", "chunked"),
            ("Expect", "100-continue"),
            ("Upgrade", "websocket"),
            ("Proxy-Authorization", auth_token),
            ("Proxy-Connection", "keep-alive"),
            ("Keep-Alive", "timeout=5"),
            ("TE", "trailers"),
            ("Trailer", "Expires"),
            ("Connection", "X-Requested-With"),
            ("Host", "127.0.0.1:8080"),
        ):
            with self.subTest(forbidden=forbidden_header):
                with self.assertRaises(PROXY.Rejected):
                    PROXY.validate_request("POST", "/monitor/control/manual-ztp", post_headers + [forbidden_header])

        for allowed_get in (
            "/monitor/monitor.html",
            "/monitor/99-output-p2p/p2p-air.html",
            "/monitor/99-output-p2p/p2p-air.xlsx",
            "/monitor/99-output-p2p/Example%20Site%20P2P-lldpq.html",
            "/monitor/control/ztp-monitor",
            "/cgi-bin/switch-collection-control",
        ):
            with self.subTest(allowed_get=allowed_get):
                PROXY.validate_request("GET", allowed_get, [("Host", "127.0.0.1:8080")])
                PROXY.validate_request("HEAD", allowed_get, [("Host", "127.0.0.1:8080")])

        for denied_target in (
            "/monitor/../DAY0-Prepare/11-load.py",
            "/monitor/99-output-p2p/../secret.html",
            "/monitor/99-output-p2p/%2e%2e/a.html",
            "/monitor/99-output-p2p/a%2Fb.html",
            "/monitor/99-output-p2p/.hidden.html",
            "/monitor/99-output-p2p/nested/file.html",
            "/monitor/99-output-p2p/script.py",
            "/monitor/status/manual-ztp.status.json",
            "/DAY0-Prepare/template/01-global.yaml",
            "/monitor/control/%6danual-ztp",
            "//evil.example/monitor/monitor.html",
        ):
            with self.subTest(denied_target=denied_target):
                with self.assertRaises(PROXY.Rejected):
                    PROXY.validate_request("GET", denied_target, [("Host", "127.0.0.1:8080")])

    def test_live_proxy_over_socket_transport_reaches_all_three_cgi_guards(self) -> None:
        auth_token = "Basic " + base64.b64encode(b"nvis:placeholder").decode("ascii")
        observed_targets: list[str] = []

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as upstream_listener:
            upstream_listener.bind(("127.0.0.1", 0))
            upstream_listener.listen(8)
            upstream_addr = upstream_listener.getsockname()
            stop_upstream = threading.Event()

            def serve_upstream() -> None:
                upstream_listener.settimeout(0.2)
                cgi_by_path = {
                    "/monitor/control/manual-ztp": self.manual_cgi,
                    "/monitor/control/switch-collection": self.switch_cgi,
                    "/monitor/control/ztp-monitor": self.ztp_cgi,
                    "/cgi-bin/manual-ztp-control": self.manual_cgi,
                }
                while not stop_upstream.is_set():
                    try:
                        conn, _peer = upstream_listener.accept()
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    with conn:
                        data = bytearray()
                        while True:
                            chunk = conn.recv(4096)
                            if not chunk:
                                break
                            data.extend(chunk)
                        head, _sep, _body = bytes(data).partition(b"\r\n\r\n")
                        lines = head.decode("ascii").split("\r\n")
                        _method, target, _proto = lines[0].split(" ")
                        headers = dict(line.split(": ", 1) for line in lines[1:])
                        observed_targets.append(target)
                        cgi = cgi_by_path[target]
                        with mock.patch.dict(
                            cgi.os.environ,
                            {
                                "SERVER_ADDR": "192.0.2.40",
                                "SERVER_PORT": "80",
                                "CONTROL_SERVICE_PORT": "80",
                                "REQUEST_SCHEME": "http",
                                "HTTPS": "off",
                                "HTTP_HOST": headers["Host"],
                                "HTTP_ORIGIN": headers["Origin"],
                                "HTTP_SEC_FETCH_SITE": headers["Sec-Fetch-Site"],
                            },
                            clear=True,
                        ):
                            guard_result = cgi.post_control_guard()
                        payload = b'{"ok":true}' if guard_result == (True, "") else b'{"ok":false}'
                        status_line = b"200 OK" if guard_result == (True, "") else b"403 Forbidden"
                        conn.sendall(
                            b"HTTP/1.1 "
                            + status_line
                            + b"\r\nContent-Type: application/json\r\nContent-Length: "
                            + str(len(payload)).encode("ascii")
                            + b"\r\n\r\n"
                            + payload
                        )

            upstream_thread = threading.Thread(target=serve_upstream, daemon=True)
            upstream_thread.start()
            try:
                with _running_proxy(
                    lambda _cfg, req: PROXY.socket_exchange(upstream_addr, req, timeout=5.0)
                ) as proxy_port:
                    local_host = f"127.0.0.1:{proxy_port}"
                    local_origin = f"http://{local_host}"
                    for path, xrw in (
                        ("/monitor/control/manual-ztp", "ManualZTPControl"),
                        ("/monitor/control/switch-collection", "SwitchCollectionControl"),
                        ("/monitor/control/ztp-monitor", "ZTPMonitorControl"),
                        ("/cgi-bin/manual-ztp-control", "ManualZTPControl"),
                    ):
                        conn = http.client.HTTPConnection("127.0.0.1", proxy_port, timeout=5)
                        conn.request(
                            "POST",
                            path,
                            b"action=preview",
                            headers={
                                "Host": local_host,
                                "Origin": local_origin,
                                "Sec-Fetch-Site": "same-origin",
                                "X-Requested-With": xrw,
                                "Content-Type": "application/x-www-form-urlencoded",
                                "Authorization": auth_token,
                            },
                        )
                        resp = conn.getresponse()
                        self.assertEqual(200, resp.status)
                        self.assertEqual(b'{"ok":true}', resp.read())
                        conn.close()

                    # Cross-origin / bad header never reaches upstream
                    before_count = len(observed_targets)
                    conn = http.client.HTTPConnection("127.0.0.1", proxy_port, timeout=5)
                    conn.request(
                        "POST",
                        "/monitor/control/manual-ztp",
                        b"action=preview",
                        headers={
                            "Host": local_host,
                            "Origin": "http://127.0.0.1:9999",
                            "Sec-Fetch-Site": "same-origin",
                            "X-Requested-With": "ManualZTPControl",
                            "Content-Type": "application/x-www-form-urlencoded",
                            "Authorization": auth_token,
                        },
                    )
                    denied = conn.getresponse()
                    self.assertEqual(400, denied.status)
                    self.assertIn("请求未发送", denied.read().decode("utf-8"))
                    conn.close()
                    self.assertEqual(before_count, len(observed_targets))
            finally:
                stop_upstream.set()
                upstream_thread.join(timeout=3)

        self.assertEqual(
            [
                "/monitor/control/manual-ztp",
                "/monitor/control/switch-collection",
                "/monitor/control/ztp-monitor",
                "/cgi-bin/manual-ztp-control",
            ],
            observed_targets,
        )

    def test_ssh_exchange_spawns_bounded_no_shell_devnull_stderr_child(self) -> None:
        original_popen = subprocess.Popen
        calls: list[tuple[object, dict[str, object]]] = []

        def fake_ssh(argv, **kwargs):
            calls.append((argv, kwargs))
            return original_popen(
                [
                    sys.executable,
                    "-c",
                    (
                        "import sys; sys.stdin.buffer.read(); "
                        "sys.stdout.buffer.write(b'HTTP/1.1 200 OK\\r\\nContent-Type: application/json\\r\\nContent-Length: 2\\r\\n\\r\\n{}')"
                    ),
                ],
                **kwargs,
            )

        with mock.patch.object(PROXY.subprocess, "Popen", side_effect=fake_ssh):
            raw = PROXY.ssh_exchange(
                PROXY.Config("192.0.2.40", "operator@bastion.example"),
                b"GET /monitor/control/ztp-monitor HTTP/1.1\r\nHost: 192.0.2.40\r\n\r\n",
            )
        status, _headers, body = PROXY.parse_response(raw, "GET")
        self.assertEqual(200, status)
        self.assertEqual(b"{}", body)
        self.assertEqual(1, len(calls))
        self.assertNotIn("shell", calls[0][1])
        self.assertEqual(subprocess.DEVNULL, calls[0][1]["stderr"])

    def test_workstation_only_exclusion_across_upload_sync_and_docker_image(self) -> None:
        self.assertIn("tools/monitor-loopback-proxy.py", CONTRACT.WORKSTATION_ONLY_TOOLS)
        self.assertFalse(CONTRACT.is_tools_deployable_file("tools/monitor-loopback-proxy.py"))
        self.assertEqual(
            "workstation-only tool",
            CONTRACT.transfer_exclude_reason("tools/monitor-loopback-proxy.py"),
        )

        package_common = load_script("wt1d_package_common", ROOT / "tools/_package_common.py")
        sync_code = load_script("wt1d_sync_code", ROOT / "tools/sync-code.py")
        activate = load_script("wt1d_docker_activate", ROOT / "infra/docker/activate.py")

        self.assertNotIn(
            "tools/monitor-loopback-proxy.py",
            activate.image_source_paths(ROOT),
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            project = root / "DAY0-Prepare" / "fixture"
            project.mkdir(parents=True)
            (root / "requirements-container-top-level.lock").write_text("Jinja2==3.1.6\n", encoding="utf-8")
            (root / "tools/lldp-analyze-tool").mkdir(parents=True)
            (root / "tools/ibdiagnet-analyze-tool").mkdir(parents=True)
            for name in ("monitor-loopback-proxy.py", "control-auth.py"):
                (root / "tools" / name).write_text("# synthetic\n", encoding="utf-8")
            with mock.patch.multiple(package_common, ROOT=root, DAY0=root / "DAY0-Prepare"), mock.patch.object(
                package_common, "setup_managed_links", return_value=set()
            ):
                selector = package_common.PackageFilter(
                    project,
                    root / "out.tar.gz",
                    include_images=False,
                    include_apps=False,
                    include_firmware=False,
                    max_file_size=1024,
                    day0_all=False,
                )
                self.assertIsNone(selector(tarfile.TarInfo("./tools/monitor-loopback-proxy.py")))
                self.assertIsNotNone(selector(tarfile.TarInfo("./tools/control-auth.py")))
            with mock.patch.multiple(
                sync_code,
                ROOT=root,
                DAY0=root / "DAY0-Prepare",
                CODE_DIRECTORIES=("tools",),
                DAY0_CODE_DIRECTORIES=(),
            ), mock.patch.object(sync_code, "package_setup_managed_links", return_value=set()):
                jobs = sync_code.build_jobs(project, "/synthetic/remote")
                sources = {str(source.relative_to(root)) for job in jobs for source in job.sources}
                self.assertNotIn("tools/monitor-loopback-proxy.py", sources)
                self.assertIn("tools/control-auth.py", sources)


if __name__ == "__main__":
    unittest.main()
