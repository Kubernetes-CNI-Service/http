"""Shared HTTP service-endpoint and caller convergence contracts."""

from __future__ import annotations

import importlib.util
import ipaddress
from dataclasses import replace
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

import yaml


ROOT = Path(__file__).resolve().parents[1]


def load_module(name: str, relative: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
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


LOAD = load_module("service_endpoint_load", "DAY0-Prepare/11-load.py")
SETUP = load_module("service_endpoint_setup", "DAY0-Prepare/01-a-setup.py")
DHCP = load_module(
    "service_endpoint_dhcp",
    "ztp/config/isc-dhcp-server/c1-generate_dhcp.py",
)
MANUAL = load_module("service_endpoint_manual", "ztp/manual-ztp.py")
DEPLOY = load_module("service_endpoint_deploy", "infra/deploy_infra.py")
CONTRACT = load_module("service_endpoint_contract", "tools/project_contract.py")
RUNTIME = load_module("service_endpoint_runtime", "tools/ztp_service_runtime.py")


INVALID_SERVICE_ADDRESSES = (
    "",
    "0.0.0.0",
    "127.0.0.1",
    "169.254.23.8",
    "224.0.0.1",
    "255.255.255.255",
    "192.0.2.010",
    "2001:db8::10",
    "fe80::1%en0",
)


STRICT_INVALID_SERVICE_VALUES = INVALID_SERVICE_ADDRESSES + (
    ["192.0.2.10"],
    True,
    3221225994,
    192.0,
)


def subnet_csv(service_ip: str) -> str:
    return (
        "shared_network,subnet,netmask,range_start,range_end,routers,"
        "ztp_service_ip,cumulus_profile,nvos_ztp\n"
        "management,192.0.2.0,255.255.255.0,192.0.2.50,192.0.2.99,"
        f"192.0.2.1,{service_ip},oob,no\n"
    )


def http_owner(
    name: str, ifindex: int, *, eligible: bool, reason: str | None = None,
) -> dict[str, object]:
    return {
        "ifname": name, "ifindex": ifindex,
        "eligible": eligible, "reason": reason,
    }


class ServiceEndpointConvergenceTests(unittest.TestCase):
    def test_f02_enabled_http_requires_independent_explicit_address_at_admission(self):
        document = yaml.safe_load(
            (ROOT / "DAY0-Prepare/template/01-global.yaml").read_text(
                encoding="utf-8"
            )
        )
        document["common"]["mgmt"]["http"].pop("address", None)
        with tempfile.TemporaryDirectory() as directory:
            global_yaml = Path(directory) / "01-global.yaml"
            global_yaml.write_text(yaml.safe_dump(document), encoding="utf-8")
            errors, _warnings = SETUP._validate_global_yaml(global_yaml)
            self.assertTrue(
                any("common.mgmt.http.address" in error for error in errors), errors,
            )
            with self.assertRaisesRegex(LOAD.LoadError, "common.mgmt.http.address"):
                LOAD.load_global(global_yaml)


    def test_f02_dhcp_generator_rejects_missing_independent_http_address(self):
        document = yaml.safe_load(
            (ROOT / "DAY0-Prepare/template/01-global.yaml").read_text(
                encoding="utf-8"
            )
        )
        document["common"]["mgmt"]["http"].pop("address")
        with tempfile.TemporaryDirectory() as directory:
            global_yaml = Path(directory) / "01-global.yaml"
            global_yaml.write_text(yaml.safe_dump(document), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "common.mgmt.http.address"):
                DHCP.load_project_global(global_yaml)

    def test_f02_dhcp_urls_use_independent_http_address_not_ztp_service_ip(self):
        with tempfile.TemporaryDirectory() as directory:
            subnet = Path(directory) / "02-dhcp-subnet_config.csv"
            subnet.write_text(subnet_csv("192.0.2.10"), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "HTTP service IPv4"):
                DHCP.load_subnet_csv(subnet, "/ztp")
            rows = DHCP.load_subnet_csv(
                subnet, "/ztp", http_address="198.51.100.20",
            )
            self.assertEqual("192.0.2.10", rows[0]["ztp_service_ip"])
            self.assertEqual(
                "http://198.51.100.20/ztp/ztp-bootstrap_oob.sh",
                rows[0]["cumulus_provision_url"],
            )

    def test_f02_global_load_and_dhcp_generator_share_explicit_http_authority(self):
        document = yaml.safe_load(
            (ROOT / "DAY0-Prepare/template/01-global.yaml").read_text(
                encoding="utf-8",
            )
        )
        document["common"]["mgmt"]["http"]["address"] = "198.51.100.20"
        document["common"]["mgmt"]["http"]["port"] = 8080
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            global_yaml = root / "01-global.yaml"
            subnet = root / "02-dhcp-subnet_config.csv"
            global_yaml.write_text(yaml.safe_dump(document), encoding="utf-8")
            subnet.write_text(subnet_csv("192.0.2.10"), encoding="utf-8")
            settings = LOAD.load_global(global_yaml)
            prefix, _schema, port, address = DHCP.load_project_global(global_yaml)
            self.assertEqual("198.51.100.20", settings.http_address)
            self.assertEqual(("/ztp", 8080, "198.51.100.20"), (prefix, port, address))
            rows = DHCP.load_subnet_csv(
                subnet, prefix, port=port, http_address=address,
            )
            self.assertEqual("192.0.2.10", rows[0]["ztp_service_ip"])
            self.assertEqual(
                "http://198.51.100.20:8080/ztp/ztp-bootstrap_oob.sh",
                rows[0]["cumulus_provision_url"],
            )
            self.assertEqual(
                [(ipaddress.IPv4Network("192.0.2.0/24"),
                  "http://198.51.100.20:8080/ztp/ztp-bootstrap_oob.sh")],
                MANUAL.provision_urls(subnet, global_yaml),
            )
            ztp_root = root / "ztp"
            templates = ztp_root / "templates"
            templates.mkdir(parents=True)
            for filename in ("ztp-bootstrap.sh", "ztp.json"):
                (templates / filename).write_bytes(
                    (ROOT / "ztp/templates" / filename).read_bytes()
                )
            pubkey = root / "operator.pub"
            pubkey.write_text("ssh-ed25519 AAAATEST operator\n", encoding="utf-8")
            settings = LOAD.apply_subnet_service_ips(settings, subnet)
            with mock.patch.object(LOAD, "ZTP_DIR", ztp_root):
                LOAD.render_ztp_runtime(settings, (pubkey,), frozenset({"eth"}))
            bootstrap = (ztp_root / "ztp-bootstrap_oob.sh").read_text(
                encoding="utf-8",
            )
            self.assertIn('ZTP_SERVER="http://198.51.100.20:8080"', bootstrap)
            self.assertIn(
                'MANUAL_ZTP_OOB_URL="http://198.51.100.20:8080/'
                'ztp/ztp-bootstrap_oob.sh"', bootstrap,
            )
            ztp_json = (ztp_root / "ztp.json").read_text(encoding="utf-8")
            self.assertIn(
                '"url": "http://198.51.100.20:8080/ztp/'
                'ztp-bootstrap_oob.sh"', ztp_json,
            )

    def test_f02_publication_plan_uses_explicit_http_authority(self):
        settings = LOAD.GlobalSettings(
            dhcp_enabled=True, dhcp_package="isc-dhcp-server",
            http_enabled=True, http_package="apache2", http_root=ROOT,
            ztp_enabled=True, ztp_prefix="/ztp",
            ztp_ips={"prod_oob": ("192.0.2.10",)},
            boot_ips=("192.0.2.11",), versions={},
            http_port=8080, http_address="198.51.100.20",
        )
        plan = LOAD.publication_plan_for(
            settings, pubkey_names=("operator.pub",), image_names=(),
        )
        published = LOAD.device_visible_urls(plan)
        self.assertTrue(published)
        self.assertEqual(
            {"198.51.100.20"},
            {str(row.endpoint.address) for row in published},
        )
        self.assertTrue(all(
            row.url.startswith("http://198.51.100.20:8080")
            for row in published
        ))

    def test_f02_publication_plan_rejects_missing_http_address(self):
        settings = LOAD.GlobalSettings(
            dhcp_enabled=True, dhcp_package="isc-dhcp-server",
            http_enabled=True, http_package="apache2", http_root=ROOT,
            ztp_enabled=True, ztp_prefix="/ztp",
            ztp_ips={"prod_oob": ("192.0.2.10",)}, versions={},
        )
        with self.assertRaisesRegex(LOAD.LoadError, "common.mgmt.http.address"):
            LOAD.publication_plan_for(
                settings, pubkey_names=(), image_names=(),
            )

    def test_f02_url_network_gate_checks_explicit_http_address_not_subnet_ztp_ip(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subnet = root / "02-dhcp-subnet_config.csv"
            subnet.write_text(subnet_csv("192.0.2.10"), encoding="utf-8")
            settings = LOAD.GlobalSettings(
                dhcp_enabled=True, dhcp_package="isc-dhcp-server",
                http_enabled=True, http_package="apache2", http_root=root,
                ztp_enabled=True, ztp_prefix="/ztp",
                ztp_ips={"prod_oob": ("192.0.2.10",)}, versions={},
                http_address="198.51.100.20",
            )
            inputs = LOAD.ProjectInputs(
                global_file=root / "01-global.yaml",
                devices_file=root / "02-devices_config.csv",
                subnet_file=subnet, p2p_file=root / "p2p.xlsx",
                device_types=frozenset({"eth"}), pubkeys=(), settings=settings,
            )
            with mock.patch.object(
                LOAD, "_local_ipv4_assignments",
                return_value={"198.51.100.20": {("eno2", 24)}},
            ):
                LOAD.ensure_ztp_url_network_ready(inputs)

    def test_f02_manual_ztp_rejects_active_subnet_without_http_address(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subnet = root / "02-dhcp-subnet_config.csv"
            global_yaml = root / "01-global.yaml"
            subnet.write_text(subnet_csv("192.0.2.10"), encoding="utf-8")
            global_yaml.write_text(
                "common:\n  mgmt:\n    ztp:\n      ztp_url_prefix: /ztp\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(
                MANUAL.ManualZtpError, "common.mgmt.http.address",
            ):
                MANUAL.provision_urls(subnet, global_yaml)

    def test_f02_load_render_rejects_missing_http_address_before_output(self):
        settings = LOAD.GlobalSettings(
            dhcp_enabled=True, dhcp_package="isc-dhcp-server",
            http_enabled=True, http_package="apache2", http_root=ROOT,
            ztp_enabled=True, ztp_prefix="/ztp",
            ztp_ips={"prod_oob": ("192.0.2.10",)}, versions={},
        )
        with tempfile.TemporaryDirectory() as directory:
            ztp_root = Path(directory) / "ztp"
            ztp_root.mkdir()
            pubkey = Path(directory) / "operator.pub"
            pubkey.write_text("ssh-ed25519 AAAATEST operator\n", encoding="utf-8")
            with mock.patch.object(LOAD, "ZTP_DIR", ztp_root), \
                    self.assertRaisesRegex(LOAD.LoadError, "common.mgmt.http.address"):
                LOAD.render_ztp_runtime(
                    settings, (pubkey,), frozenset({"eth"}), dry_run=False,
                )
            self.assertEqual([], list(ztp_root.iterdir()))

    def test_shared_http_ownership_allows_eligible_duplicates_with_optional_ceiling(self):
        owners = (
            http_owner("eno2", 7, eligible=True),
            http_owner("eno3", 8, eligible=True),
        )
        validate = CONTRACT.validate_http_listener_ownership
        for ceiling in ((), ("eno2", "eno3")):
            with self.subTest(allowlist=ceiling):
                accepted = validate(
                    "198.51.100.5", owners, allowlist=ceiling,
                )
                self.assertEqual(
                    {"eno2", "eno3"},
                    {owner["ifname"] for owner in accepted},
                )
                self.assertEqual(
                    accepted,
                    validate(
                        "198.51.100.5", tuple(reversed(owners)),
                        allowlist=ceiling,
                    ),
                )

    def test_shared_http_ownership_enforces_active_allowlist_ceiling(self):
        owners = (
            http_owner("eno2", 7, eligible=True),
            http_owner("eno3", 8, eligible=True),
        )
        with self.assertRaises(ValueError) as caught:
            CONTRACT.validate_http_listener_ownership(
                "198.51.100.5", owners, allowlist=("eno2",),
            )
        self.assertIn("eno2", str(caught.exception))
        self.assertIn("eno3", str(caught.exception))

    def test_shared_http_ownership_records_ineligible_duplicates(self):
        owners = (
            http_owner("eno2", 7, eligible=True),
            http_owner("eno3", 8, eligible=False, reason="link is down"),
        )
        accepted = CONTRACT.validate_http_listener_ownership(
            "198.51.100.5", owners, allowlist=("eno2",),
        )
        self.assertEqual({"eno2", "eno3"}, {row["ifname"] for row in accepted})
        self.assertEqual(
            "link is down",
            next(row["reason"] for row in accepted if row["ifname"] == "eno3"),
        )

    def test_shared_http_ownership_rejects_no_eligible_owner(self):
        owners = (
            http_owner("eno2", 7, eligible=False, reason="link is down"),
            http_owner("dummy0", 8, eligible=False, reason="virtual link"),
        )
        with self.assertRaises(ValueError) as caught:
            CONTRACT.validate_http_listener_ownership(
                "198.51.100.5", owners, allowlist=("eno2",),
            )
        for name in ("eno2", "dummy0"):
            self.assertIn(name, str(caught.exception))


    def test_shared_http_listener_merge_keeps_ztp_identity_independent(self):
        merge = CONTRACT.merge_http_listener_addresses
        self.assertEqual(
            ("192.0.2.10", "198.51.100.5"),
            merge(("192.0.2.10", "198.51.100.5"), None),
        )
        self.assertEqual(("198.51.100.5",), merge((), "198.51.100.5"))
        self.assertEqual(
            ("192.0.2.10",),
            merge(("192.0.2.10",), "192.0.2.10"),
        )
        self.assertEqual(
            ("192.0.2.10", "198.51.100.5"),
            merge(("192.0.2.10", "192.0.2.10"), "198.51.100.5"),
        )
        self.assertEqual(
            ("192.0.2.10", "198.51.100.5"),
            merge(("198.51.100.5", "192.0.2.10"), None),
        )
        self.assertEqual(
            ("192.0.2.10", "198.51.100.80", "203.0.113.80"),
            merge(("192.0.2.10",), ["203.0.113.80", "198.51.100.80"]),
        )
        invalid_http_addresses = tuple(
            item for item in STRICT_INVALID_SERVICE_VALUES if not isinstance(item, list)
        ) + (
            [],
            ["192.0.2.10", "192.0.2.10"],
            ["192.0.2.10", "127.0.0.1"],
        )
        for address in invalid_http_addresses:
            with self.subTest(http_address=address):
                with self.assertRaisesRegex(ValueError, "common.mgmt.http.address"):
                    merge(("192.0.2.10",), address)
        with self.assertRaisesRegex(ValueError, "ZTP service IPv4"):
            merge(("0.0.0.0",), None)

    def test_declared_http_address_is_validated_by_both_global_readers(self):
        document = yaml.safe_load(
            (ROOT / "DAY0-Prepare/template/01-global.yaml").read_text(
                encoding="utf-8"
            )
        )
        document["common"]["mgmt"]["http"]["port"] = 8080
        with tempfile.TemporaryDirectory() as directory:
            global_yaml = Path(directory) / "01-global.yaml"
            for address in (
                "not-ip", "", "0.0.0.0", "127.0.0.1", "169.254.23.8",
                "224.0.0.1", "255.255.255.255", "192.0.2.010",
                "2001:db8::10", [], ["198.51.100.5", "198.51.100.5"],
                ["198.51.100.5", "127.0.0.1"], True, 3325256709,
            ):
                document["common"]["mgmt"]["http"]["address"] = address
                global_yaml.write_text(
                    yaml.safe_dump(document), encoding="utf-8"
                )
                with self.subTest(address=address, reader="setup"):
                    errors, _warnings = SETUP._validate_global_yaml(global_yaml)
                    self.assertTrue(
                        any("common.mgmt.http.address" in error for error in errors),
                        errors,
                    )
                with self.subTest(address=address, reader="load"):
                    with self.assertRaises(LOAD.LoadError):
                        LOAD.load_global(global_yaml)

            for valid_address in ("198.51.100.5", ["198.51.100.5", "203.0.113.5"]):
                document["common"]["mgmt"]["http"]["address"] = valid_address
                global_yaml.write_text(yaml.safe_dump(document), encoding="utf-8")
                errors, _warnings = SETUP._validate_global_yaml(global_yaml)
                self.assertEqual([], errors)
                settings = LOAD.load_global(global_yaml)
                self.assertEqual("198.51.100.5", settings.http_address)
                self.assertEqual(8080, settings.http_port)
                self.assertEqual((), settings.service_ips)

    def test_http_only_declared_address_is_checked_locally_without_ztp(self):
        document = yaml.safe_load(
            (ROOT / "DAY0-Prepare/template/01-global.yaml").read_text(
                encoding="utf-8"
            )
        )
        mgmt = document["common"]["mgmt"]
        mgmt["http"]["address"] = "198.51.100.5"
        mgmt["dhcp-server"]["status"] = "disabled"
        mgmt["ztp"]["status"] = "disabled"
        with tempfile.TemporaryDirectory() as directory:
            global_yaml = Path(directory) / "01-global.yaml"
            global_yaml.write_text(yaml.safe_dump(document), encoding="utf-8")
            settings = replace(
                LOAD.load_global(global_yaml), http_root=LOAD.HTTP_ROOT
            )
            self.assertEqual((), settings.service_ips)
            with mock.patch.object(
                LOAD, "local_ipv4_addresses", return_value={"198.51.100.5"}
            ):
                self.assertTrue(LOAD.validate_management_host(settings))
            with mock.patch.object(
                LOAD, "local_ipv4_addresses", return_value={"192.0.2.10"}
            ):
                self.assertFalse(LOAD.validate_management_host(settings))



    def test_shared_endpoint_value_and_port_contract(self):
        endpoint = CONTRACT.validate_service_endpoint(
            "192.0.2.10", field="service endpoint"
        )
        self.assertIsInstance(endpoint, CONTRACT.ServiceEndpoint)
        self.assertEqual("192.0.2.10", endpoint.host)
        self.assertEqual(80, endpoint.port)
        self.assertEqual("Listen 192.0.2.10:80", endpoint.listen_directive)
        self.assertEqual("http://192.0.2.10", endpoint.origin)
        self.assertEqual(
            "http://192.0.2.10:8080",
            CONTRACT.validate_service_endpoint(
                "192.0.2.10", 8080, field="service endpoint"
            ).origin,
        )
        for value in (True, "80", 80.0, 0, 65536):
            with self.subTest(port=value):
                with self.assertRaises(ValueError):
                    CONTRACT.validate_service_endpoint(
                        "192.0.2.10", value, field="service endpoint"
                    )
        local_addresses = mock.Mock(
            return_value=("192.0.2.10", "192.0.2.10", "198.51.100.5")
        )
        self.assertEqual(
            endpoint,
            CONTRACT.validate_local_service_endpoint(
                "192.0.2.10",
                field="service endpoint",
                local_addresses=local_addresses,
            ),
        )
        local_addresses.assert_called_once_with()
        with self.assertRaisesRegex(ValueError, "assigned to this host"):
            CONTRACT.validate_local_service_endpoint(
                "192.0.2.11",
                field="service endpoint",
                local_addresses=lambda: ("192.0.2.10",),
            )
        unused_enumerator = mock.Mock(side_effect=AssertionError("must not run"))
        with self.assertRaises(ValueError):
            CONTRACT.validate_local_service_endpoint(
                "127.0.0.1",
                field="service endpoint",
                local_addresses=unused_enumerator,
            )
        unused_enumerator.assert_not_called()

    def test_shared_endpoint_rejects_every_strict_invalid_address_shape(self):
        for value in STRICT_INVALID_SERVICE_VALUES:
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    CONTRACT.validate_service_endpoint(
                        value, field="service endpoint"
                    )

    def test_native_listener_normalizer_returns_endpoint_carriers(self):
        endpoints = LOAD._canonical_apache_listener_addresses(("192.0.2.10",))
        self.assertEqual(1, len(endpoints))
        self.assertEqual("ServiceEndpoint", type(endpoints[0]).__name__)
        self.assertEqual("Listen 192.0.2.10:80", endpoints[0].listen_directive)


    def test_subnet_service_ip_callers_share_the_rejection_boundary(self):
        for value in INVALID_SERVICE_ADDRESSES:
            row = {
                "ztp_service_ip": value,
                "cumulus_profile": "oob",
                "nvos_ztp": "no",
            }
            with self.subTest(caller="load", value=value):
                with self.assertRaises(LOAD.LoadError):
                    LOAD._parse_subnet_ztp_fields(row, 2)

            with tempfile.TemporaryDirectory() as temporary:
                csv_path = Path(temporary) / "02-dhcp-subnet_config.csv"
                csv_path.write_text(subnet_csv(value), encoding="utf-8")
                with self.subTest(caller="setup", value=value):
                    errors, _warnings = SETUP._validate_subnet_csv(csv_path)
                    self.assertTrue(
                        any("ztp_service_ip" in error for error in errors), errors
                    )
                with self.subTest(caller="dhcp", value=value):
                    with self.assertRaises(SystemExit):
                        DHCP.load_subnet_csv(csv_path, "/ztp")
                global_path = Path(temporary) / "01-global.yaml"
                global_path.write_text(
                    "common:\n  mgmt:\n    ztp:\n      ztp_url_prefix: /ztp\n",
                    encoding="utf-8",
                )
                with self.subTest(caller="manual", value=value):
                    with self.assertRaises(MANUAL.ManualZtpError):
                        MANUAL.provision_urls(csv_path, global_path)

    def test_subnet_service_ip_callers_preserve_valid_rendered_values(self):
        row = {
            "ztp_service_ip": "192.0.2.10",
            "cumulus_profile": "oob",
            "nvos_ztp": "no",
        }
        self.assertEqual(
            ("192.0.2.10", "oob", "no"),
            LOAD._parse_subnet_ztp_fields(row, 2),
        )
        with tempfile.TemporaryDirectory() as temporary:
            csv_path = Path(temporary) / "02-dhcp-subnet_config.csv"
            csv_path.write_text(subnet_csv("192.0.2.10"), encoding="utf-8")
            self.assertEqual(([], []), SETUP._validate_subnet_csv(csv_path))
            rows = DHCP.load_subnet_csv(
                csv_path, "/ztp", http_address="192.0.2.10",
            )
            self.assertEqual(1, len(rows))
            self.assertEqual(
                {
                    "ztp_service_ip": "192.0.2.10",
                    "cumulus_profile": "oob",
                    "nvos_ztp": "no",
                    "cumulus_provision_url": (
                        "http://192.0.2.10/ztp/ztp-bootstrap_oob.sh"
                    ),
                    "bootfile_name": "",
                    "_network": ipaddress.IPv4Network("192.0.2.0/24"),
                },
                {
                    key: rows[0][key]
                    for key in (
                        "ztp_service_ip",
                        "cumulus_profile",
                        "nvos_ztp",
                        "cumulus_provision_url",
                        "bootfile_name",
                        "_network",
                    )
                },
            )
            global_path = Path(temporary) / "01-global.yaml"
            global_path.write_text(
                "common:\n  mgmt:\n    http: {address: 192.0.2.10}\n"
                "    ztp:\n      ztp_url_prefix: /ztp\n",
                encoding="utf-8",
            )
            self.assertEqual(
                [(
                    ipaddress.IPv4Network("192.0.2.0/24"),
                    "http://192.0.2.10/ztp/ztp-bootstrap_oob.sh",
                )],
                MANUAL.provision_urls(csv_path, global_path),
            )

    def test_explicit_http_source_must_be_a_local_service_address(self):
        for value in INVALID_SERVICE_ADDRESSES:
            with self.subTest(value=value):
                with self.assertRaises(DEPLOY.DeployError):
                    DEPLOY.determine_http_source_ip([], explicit_ip=value)
        with mock.patch.object(
            DEPLOY, "_local_ipv4_addresses", return_value={"192.0.2.10"}
        ):
            self.assertEqual(
                "192.0.2.10",
                DEPLOY.determine_http_source_ip([], explicit_ip="192.0.2.10"),
            )
            with self.assertRaises(DEPLOY.DeployError):
                DEPLOY.determine_http_source_ip([], explicit_ip="192.0.2.11")

    def test_deploy_module_imports_shared_contract_from_arbitrary_cwd(self):
        with tempfile.TemporaryDirectory() as temporary:
            result = subprocess.run(
                [
                    sys.executable,
                    "-c",
                    (
                        "import runpy; "
                        f"runpy.run_path({str(ROOT / 'infra/deploy_infra.py')!r}, "
                        "run_name='service_endpoint_import_probe')"
                    ),
                ],
                cwd=temporary,
                text=True,
                capture_output=True,
            )
        self.assertEqual(0, result.returncode, result.stderr)

    def test_host_enumerators_apply_the_shared_service_boundary(self):
        result = SimpleNamespace(
            returncode=0,
            stdout=(
                "1: lo inet 127.0.0.1/8\n"
                "2: eth0 inet 169.254.23.8/16\n"
                "2: eth0 inet 192.0.2.10/24\n"
            ),
        )
        with mock.patch.object(LOAD.shutil, "which", side_effect=lambda name: name == "ip"):
            with mock.patch.object(LOAD, "_run_subprocess", return_value=result):
                self.assertEqual({"192.0.2.10"}, LOAD.local_ipv4_addresses())
        with mock.patch.object(DEPLOY.shutil, "which", return_value=True):
            with mock.patch.object(DEPLOY.subprocess, "run", return_value=result):
                self.assertEqual("192.0.2.10", DEPLOY._interface_ipv4("eth0"))

    def test_deploy_local_ipv4_enumerator_uses_ip_and_filters_other_families(self):
        result = SimpleNamespace(
            returncode=0,
            stdout=(
                "1: lo inet 127.0.0.1/8 scope host lo\n"
                "2: eth0 inet 169.254.23.8/16 scope link eth0\n"
                "2: eth0 inet 192.0.2.10/24 scope global eth0\n"
                "2: eth0 inet6 fe80::1%eth0/64 scope link\n"
            ),
        )
        with mock.patch.object(
            DEPLOY.shutil, "which", side_effect=lambda name: name == "ip"
        ):
            with mock.patch.object(
                DEPLOY.subprocess, "run", return_value=result
            ) as run:
                self.assertEqual(
                    {"192.0.2.10"}, DEPLOY._local_ipv4_addresses()
                )
        run.assert_called_once_with(
            ["ip", "-4", "-o", "addr", "show"],
            text=True,
            capture_output=True,
        )

    def test_deploy_local_ipv4_enumerator_falls_back_to_ifconfig(self):
        ip_failure = SimpleNamespace(returncode=1, stdout="")
        ifconfig_result = SimpleNamespace(
            returncode=0,
            stdout=(
                "lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST>\n"
                "\tinet 127.0.0.1 netmask 0xff000000\n"
                "en0: flags=8863<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST>\n"
                "\tinet6 fe80::1%en0 prefixlen 64 scopeid 0x4\n"
                "\tinet 198.51.100.10 netmask 0xffffff00 broadcast 198.51.100.255\n"
            ),
        )
        with mock.patch.object(DEPLOY.shutil, "which", return_value=True):
            with mock.patch.object(
                DEPLOY.subprocess,
                "run",
                side_effect=(ip_failure, ifconfig_result),
            ) as run:
                self.assertEqual(
                    {"198.51.100.10"}, DEPLOY._local_ipv4_addresses()
                )
        self.assertEqual(
            [
                mock.call(
                    ["ip", "-4", "-o", "addr", "show"],
                    text=True,
                    capture_output=True,
                ),
                mock.call(["ifconfig"], text=True, capture_output=True),
            ],
            run.call_args_list,
        )

    def test_deploy_local_ipv4_enumerator_returns_empty_on_no_usable_result(self):
        command_failure = SimpleNamespace(returncode=1, stdout="")
        invalid_only = SimpleNamespace(
            returncode=0,
            stdout=(
                "1: lo inet 127.0.0.1/8 scope host lo\n"
                "2: eth0 inet 169.254.23.8/16 scope link eth0\n"
                "2: eth0 inet6 fe80::1%eth0/64 scope link\n"
            ),
        )
        with self.subTest(result="commands fail"):
            with mock.patch.object(DEPLOY.shutil, "which", return_value=True):
                with mock.patch.object(
                    DEPLOY.subprocess,
                    "run",
                    side_effect=(command_failure, command_failure),
                ):
                    self.assertEqual(set(), DEPLOY._local_ipv4_addresses())
        with self.subTest(result="only unusable addresses"):
            with mock.patch.object(DEPLOY.shutil, "which", return_value=True):
                with mock.patch.object(
                    DEPLOY.subprocess,
                    "run",
                    side_effect=(invalid_only, invalid_only),
                ):
                    self.assertEqual(set(), DEPLOY._local_ipv4_addresses())
        with self.subTest(result="no enumerator installed"):
            with mock.patch.object(DEPLOY.shutil, "which", return_value=False):
                with mock.patch.object(DEPLOY.subprocess, "run") as run:
                    self.assertEqual(set(), DEPLOY._local_ipv4_addresses())
            run.assert_not_called()



if __name__ == "__main__":
    unittest.main()
