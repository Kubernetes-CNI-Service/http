#!/usr/bin/env python3
"""v3.1.23 MK-23A micro-kernel direct & subprocess workflow contract tests.

Covers:
1. `tools/exec_trace.py` (`ET-1` + `ET-2` re-entrant hook API):
   - Pure stdlib imports, `cli_args` parser (`allow_abbrev=False`, `-v/--verbose` exit 2,
     `--help` zero side effect even under `HTTP_TRACE=verbose`);
   - 3-mode (`off | light | verbose`) & 3-tier priority (`HTTP_TRACE` > `.trace-mode` >
     `01-global.yaml`, with `HTTP_TRACE=off|0` overriding `.trace-mode=verbose`);
   - Pre-disk streaming credential scrubber (`scrub_trace_text`, `scrub_argv`,
     `StreamingTraceScrubber`) across chunk boundaries (`$6$`/`$5$`/`$y$`/`$2b$` hashes,
     `https://user:pass@198.51.100.10`, PEM private keys, `Bearer`, JSON `"private_key"` /
     `"password"` / `"client_secret"`, CLI `--password`/`--eth-pass`/`--bmc-pass`/`--ufm-pass`),
     zero `--credentials-fd` descriptor consumption, and fault-injected scrubber error
     emitting `[SCRUB-DROPPED]` with zero raw leak and preserved exit code;
   - 4-pool `0700`/`0600` layout & configurable byte-quota rotation (`periodic` evicted
     before `sessions`, `crashes` preserved when `periodic` floods, active open session
     holding `.active.lock` NEVER deleted during trim);
   - Transparent terminal Tee (`.fileno()`, `.isatty()`, `.encoding`, `.buffer`, `.flush()`)
     and strict Fail-Open on read-only / `ENOSPC` trace directory preserving stdout JSON & rc;
   - Parent -> child `HTTP_TRACE_SESSION_ID` correlation, uncaught traceback / `TimeoutExpired`
     crash capture, `status`/`report`, and `export --anonymize` producing a `0600` bundle
     with `contains_project_credentials: false` and zero `cre.json`/`*.key`/`*.pem`.
2. `tools/storage_budget.py` (`OBS-4a`):
   - Hardlink `(st_dev, st_ino)` deduplication, symlink non-follow, cross-device `st_dev`
     boundary skip (`xdev`), and timeout / `max_entries` / `PermissionError` returning
     `status == "unknown"` with `allocated_bytes is None` (never `0`);
   - `collect_project_storage_report` & `python3 tools/storage_budget.py [-p PROJECT] [--json]`.
3. `tools/project_contract.py` & `DAY0-Prepare/template/01-global.yaml`:
   - `normalize_execution_trace_policy`, `normalize_ufm_rest_policy`,
     `normalize_ufm_telemetry_policy`, `normalize_ufm_obs_policy`;
   - `compute_global_yaml_domain_hashes` positive & negative matrix across
     `switches[].{eth,spx,ib,nvl}.version` vs `switches[].{ib,nvl}.upgrade`,
     `ufm` network/HA/IP vs `ufm.upgrade`, `issue-tracker`, `bcm`, and `execution-trace`.
"""

from __future__ import annotations

import ast
import copy
import errno
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tarfile
import tempfile
import textwrap
from types import MappingProxyType
import unittest
from unittest import mock

import yaml

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(ROOT / "tools"))


def _stdlib_only_imports(path: Path, allowed_local: set[str]) -> set[str]:
    stdlib = set(getattr(sys, "stdlib_module_names", ())) | set(sys.builtin_module_names) | {
        "__future__", "argparse", "atexit", "collections", "contextlib", "copy", "csv",
        "dataclasses", "datetime", "errno", "fcntl", "fnmatch", "functools", "gzip",
        "hashlib", "importlib", "io", "ipaddress", "json", "logging", "os", "pathlib",
        "posixpath", "re", "resource", "shlex", "shutil", "signal", "socket", "stat",
        "statistics", "subprocess", "sys", "tarfile", "tempfile", "threading", "time",
        "traceback", "types", "typing", "urllib", "uuid",
    }
    bad: set[str] = set()
    tree = ast.parse(path.read_bytes(), filename=str(path))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".", 1)[0]
                if top not in stdlib and top not in allowed_local:
                    bad.add(top)
        elif isinstance(node, ast.ImportFrom):
            if node.level > 0:
                if node.module and node.module.split(".", 1)[0] not in allowed_local:
                    bad.add(node.module)
            elif node.module:
                top = node.module.split(".", 1)[0]
                if top not in stdlib and top not in allowed_local:
                    bad.add(top)
    return bad


def _make_day0_tree(base: Path, project_name: str = "2026-mk23a-site", *, trace_yaml: str = "") -> tuple[Path, Path]:
    repo = base / "http"
    day0 = repo / "DAY0-Prepare"
    proj = day0 / project_name
    proj.mkdir(parents=True, mode=0o700)
    (repo / "tools").mkdir(parents=True, exist_ok=True)
    (repo / "ztp/image/cumulus").mkdir(parents=True, exist_ok=True)
    (repo / "monitor/99-output-p2p").mkdir(parents=True, exist_ok=True)
    (repo / "apps").mkdir(parents=True, exist_ok=True)

    global_body = (
        "schema_version: 2\n"
        "common:\n"
        "  mgmt:\n"
        "    http:\n"
        "      status: enabled\n"
        "      address: 203.0.113.80\n"
        "      port: 8080\n"
        "    dhcp-server:\n"
        "      status: enabled\n"
        "      package: isc-dhcp-server\n"
        "    ztp:\n"
        "      status: enabled\n"
        "      ztp_url_prefix: /ztp\n"
        + trace_yaml
        + "switches:\n"
        "- eth:\n"
        "    version: 5.16.4\n"
        "    vrr:\n"
        "      base_mac: 02:00:5e:01:00:00\n"
        "      gateway_ip: subnet_maximum\n"
    )
    (proj / "01-global.yaml").write_text(global_body, encoding="utf-8")
    (proj / "02-devices_config.csv").write_text(
        "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac,eth1_ip,netmask,eth1_gw,eth1_mac,lo_ip,sn\n"
        "oob-leaf-01,eth,oob-leaf,198.51.100.11,24,198.51.100.1,02:00:00:00:00:11,,,,,,MT2600ETH001\n"
        "ib-spine-01,ib,NA,198.51.100.21,24,198.51.100.1,02:00:00:00:00:21,,,,,,MT2600IB0001\n",
        encoding="utf-8",
    )
    (proj / "02-dhcp-subnet_config.csv").write_text(
        "shared_network,subnet,netmask,range_start,range_end,routers,ztp_service_ip\n"
        "oob,198.51.100.0,255.255.255.0,198.51.100.100,198.51.100.150,198.51.100.1,198.51.100.80\n",
        encoding="utf-8",
    )
    os.symlink(project_name, day0 / "activate-project")
    return repo, proj


class ProjectContractV3123Tests(unittest.TestCase):
    """Deliverable 3: execution-trace policy, UFM obs contracts, domain hashes, template YAML."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="mk23a-contract-")
        self.addCleanup(self._tmp.cleanup)
        self.workdir = Path(self._tmp.name).resolve()

    def test_template_01_global_yaml_parses_cleanly_and_documents_execution_trace(self) -> None:
        from tools import project_contract

        tpl_path = ROOT / "DAY0-Prepare/template/01-global.yaml"
        raw_text = tpl_path.read_text(encoding="utf-8")
        self.assertIn("execution-trace:", raw_text)
        self.assertIn("mode: light", raw_text)
        self.assertIn("max_mb: 200", raw_text)

        plain = yaml.safe_load(raw_text)
        strict = project_contract.safe_load_global_yaml(raw_text)
        self.assertEqual(plain, strict)
        pol = project_contract.normalize_execution_trace_policy(strict)
        self.assertEqual(
            {"status": "disabled", "presence": "absent", "mode": "light", "dir": None, "max_mb": 200},
            pol,
        )

    def test_normalize_execution_trace_policy_validates_modes_bounds_and_boundary_dirs(self) -> None:
        from tools import project_contract

        # Accepts absent in global_doc or mgmt_doc
        self.assertEqual("absent", project_contract.normalize_execution_trace_policy({})["presence"])
        self.assertEqual(
            "absent",
            project_contract.normalize_execution_trace_policy({"schema_version": 2, "common": {"mgmt": {}}})["presence"],
        )

        # Valid explicit configurations via global_doc and via mgmt_doc
        safe_custom_dir = str(self.workdir / "custom-trace")
        global_doc = {
            "schema_version": 2,
            "common": {
                "mgmt": {
                    "execution-trace": {
                        "status": "enabled",
                        "mode": "verbose",
                        "dir": safe_custom_dir,
                        "max_mb": 512,
                    }
                }
            },
        }
        norm = project_contract.normalize_execution_trace_policy(global_doc, http_root=ROOT)
        self.assertEqual(
            {
                "status": "enabled",
                "presence": "explicit",
                "mode": "verbose",
                "dir": safe_custom_dir,
                "max_mb": 512,
            },
            norm,
        )

        mgmt_only = {"execution-trace": {"status": "enabled"}}
        norm_mgmt = project_contract.normalize_execution_trace_policy(mgmt_only, http_root=ROOT)
        self.assertEqual("enabled", norm_mgmt["status"])
        self.assertEqual("light", norm_mgmt["mode"])
        self.assertIsNone(norm_mgmt["dir"])
        self.assertEqual(200, norm_mgmt["max_mb"])

        # Reject invalid values, boundary violations, repo source dirs, and Apache Alias public dirs
        invalid_blocks = [
            None,
            "enabled",
            {"status": "on"},
            {"status": True},
            {"status": "enabled", "mode": "off"},
            {"status": "enabled", "mode": "debug"},
            {"status": "enabled", "max_mb": 9},
            {"status": "enabled", "max_mb": 2049},
            {"status": "enabled", "max_mb": True},
            {"status": "enabled", "max_mb": "200"},
            {"status": "enabled", "extra_key": 1},
            {"status": "enabled", "dir": "relative/trace"},
            {"status": "enabled", "dir": "/var/tmp/../etc/trace"},
            {"status": "enabled", "dir": "/var/www/html/trace"},
            {"status": "enabled", "dir": str(ROOT)},
            {"status": "enabled", "dir": str(ROOT / "tools/trace-out")},
            {"status": "enabled", "dir": str(ROOT / "ztp/image/cumulus/trace")},
            {"status": "enabled", "dir": str(ROOT / "ztp/config/cumulus/latest_yaml/trace")},
            {"status": "enabled", "dir": str(ROOT / "monitor/99-output-p2p/trace")},
            {"status": "enabled", "dir": str(ROOT / "apps/trace")},
            {"status": "enabled", "dir": "/usr/lib/cgi-bin/trace"},
        ]
        for bad in invalid_blocks:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                project_contract.normalize_execution_trace_policy(
                    {"schema_version": 2, "common": {"mgmt": {"execution-trace": bad}}},
                    http_root=ROOT,
                )

        # Explicit schema_version: 1 forbids execution-trace block
        with self.assertRaises(ValueError):
            project_contract.normalize_execution_trace_policy(
                {"schema_version": 1, "common": {"mgmt": {"execution-trace": {"status": "disabled"}}}},
                http_root=ROOT,
            )

    def test_ufm_rest_and_telemetry_normalization_helpers_preserve_backward_compat(self) -> None:
        from tools import project_contract

        # Omitted in legacy projects -> backward compatible defaults
        legacy_doc = {
            "schema_version": 2,
            "servers": [{"ufm": {"version": "2.6.1-5", "vip": "198.51.100.10"}}],
        }
        obs_default = project_contract.normalize_ufm_obs_policy(legacy_doc)
        self.assertEqual("absent", obs_default["rest"]["presence"])
        self.assertEqual("enabled", obs_default["rest"]["status"])
        self.assertEqual(15, obs_default["rest"]["timeout_sec"])
        self.assertEqual(16 * 1024 * 1024, obs_default["rest"]["max_response_bytes"])
        self.assertEqual("absent", obs_default["telemetry"]["presence"])
        self.assertEqual(9001, obs_default["telemetry"]["primary_port"])
        self.assertEqual(9002, obs_default["telemetry"]["secondary_port"])
        self.assertEqual(20, obs_default["telemetry"]["timeout_sec"])
        self.assertEqual(32 * 1024 * 1024, obs_default["telemetry"]["max_response_bytes"])

        # Explicit ufm.rest & ufm.telemetry (works under both servers[].ufm and top-level ufm)
        explicit_doc = {
            "schema_version": 2,
            "ufm": {
                "vip": "198.51.100.10",
                "rest": {
                    "status": "enabled",
                    "url": "https://198.51.100.10:8443",
                    "auth_mode": "token",
                    "token_file": "ufm-token.txt",
                    "verify_tls": "ufm-ca.pem",
                    "timeout_sec": 12,
                },
                "telemetry": {
                    "status": "enabled",
                    "host": "127.0.0.1",
                    "primary_port": 9101,
                    "secondary_port": 9102,
                    "timeout_sec": 18,
                },
            },
        }
        obs = project_contract.normalize_ufm_obs_policy(explicit_doc)
        self.assertEqual("explicit", obs["rest"]["presence"])
        self.assertEqual("https://198.51.100.10:8443", obs["rest"]["url"])
        self.assertEqual("token", obs["rest"]["auth_mode"])
        self.assertEqual("ufm-token.txt", obs["rest"]["token_file"])
        self.assertEqual("ufm-ca.pem", obs["rest"]["verify_tls"])
        self.assertEqual(12, obs["rest"]["timeout_sec"])
        self.assertEqual(9101, obs["telemetry"]["primary_port"])
        self.assertEqual(9102, obs["telemetry"]["secondary_port"])

        # Reject URL-embedded credentials, path traversal in token_file, duplicate telemetry ports
        bad_url = "https://admin:" + ("bad" + "pass99") + "@198.51.100.10/ufmRest"
        for bad_ufm in (
            {"rest": {"url": bad_url}},
            {"rest": {"token_file": "../secret.txt"}},
            {"rest": {"timeout_sec": True}},
            {"telemetry": {"primary_port": 9001, "secondary_port": 9001}},
            {"telemetry": {"primary_port": 70000}},
        ):
            with self.subTest(bad_ufm=bad_ufm), self.assertRaises(ValueError):
                project_contract.normalize_ufm_obs_policy({"schema_version": 2, "ufm": bad_ufm})

    def test_compute_global_yaml_domain_hashes_positive_and_negative_matrix(self) -> None:
        from tools import project_contract, project_loader

        base_doc: dict[str, object] = {
            "schema_version": 2,
            "common": {
                "mgmt": {
                    "issue-tracker": {"status": "disabled"},
                    "dhcp-server": {"status": "enabled", "package": "isc-dhcp-server"},
                    "http": {
                        "status": "enabled",
                        "address": ["203.0.113.80"],
                        "port": 8080,
                        "fabricstudio_web_url": "https://203.0.113.80:8443",
                    },
                    "ztp": {"status": "enabled", "ztp_url_prefix": "/ztp"},
                    "bcm": {"status": "disabled"},
                    "execution-trace": {"status": "disabled", "mode": "light", "max_mb": 200},
                },
                "switch": {
                    "system": {
                        "dns": {"server": ["192.0.2.53"]},
                        "ntp": {"server": ["192.0.2.123"]},
                        "date-time": {"timezone": "Etc/UTC"},
                    }
                },
                "thresholds": {"ber_warn": "1e-12"},
            },
            "switches": [
                {
                    "eth": {
                        "version": "5.16.4",
                        "yaml-file": {"source": "built-in"},
                        "system": {"aaa": {"user": {"cumulus": {"hashed-password": "'*'"}}}},
                    }
                },
                {"spx": {"version": "5.19.0", "yaml-file": {"source": "built-in"}}},
                {
                    "ib": {
                        "version": "25-03-2008",
                        "system": {"aaa": {"user": {"admin": {"password": "*"}}}},
                        "upgrade": {
                            "package_dir": "/var/www/html",
                            "packages": {"bios": {"version": "0ACQF_06.01.009", "auto_update": True}},
                        },
                    }
                },
                {
                    "nvl": {
                        "version": "25.02.4347",
                        "upgrade": {
                            "package_dir": "/var/www/html",
                            "packages": {"bios": {"version": "0ACQF_01.04.0006", "auto_update": True}},
                        },
                    }
                },
            ],
            "ufm": {
                "vip": "198.51.100.10",
                "ha": {"primary_ip": "198.51.100.11", "secondary_ip": "198.51.100.12"},
                "upgrade": {"version": "2.6.1-5", "package": "ufm-appliance-2.6.1-5-omu.x86_64.tar"},
            },
            "servers": [
                {
                    "ufm": {
                        "version": "2.6.1-5",
                        "vip": "198.51.100.10",
                        "interfaces": {"alias": {"eth0": "eno8303"}},
                        "upgrade": {"target_version": "2.6.1-5"},
                    }
                }
            ],
        }

        snap_before = copy.deepcopy(base_doc)
        baseline = project_contract.compute_global_yaml_domain_hashes(base_doc)
        self.assertEqual(snap_before, base_doc, "compute_global_yaml_domain_hashes must not mutate input")
        self.assertEqual({"ztp_delivery_sha256", "independent_ops_sha256"}, set(baseline))
        for digest in baseline.values():
            self.assertRegex(digest, r"^[0-9a-f]{64}$")

        # Frozen ProjectContext MappingProxyType + tuples must yield identical hashes!
        frozen_doc = project_loader._freeze_value(copy.deepcopy(base_doc))
        self.assertIsInstance(frozen_doc, MappingProxyType)
        self.assertEqual(baseline, project_contract.compute_global_yaml_domain_hashes(frozen_doc))  # type: ignore[arg-type]

        # 1) Mutations that MUST ONLY change `independent_ops_sha256` (zero `ztp_delivery_sha256` drift):
        independent_mutations: list[tuple[str, object]] = []

        m_ib_upg = copy.deepcopy(base_doc)
        m_ib_upg["switches"][2]["ib"]["upgrade"]["packages"]["bios"]["version"] = "0ACQF_06.02.001"  # type: ignore[index]
        independent_mutations.append(("switches[ib].upgrade", m_ib_upg))

        m_nvl_upg = copy.deepcopy(base_doc)
        m_nvl_upg["switches"][3]["nvl"]["upgrade"]["packages"]["bios"]["version"] = "0ACQF_02.00.0001"  # type: ignore[index]
        independent_mutations.append(("switches[nvl].upgrade", m_nvl_upg))

        m_ufm_upg = copy.deepcopy(base_doc)
        m_ufm_upg["ufm"]["upgrade"]["version"] = "2.6.1-9"  # type: ignore[index]
        independent_mutations.append(("ufm.upgrade", m_ufm_upg))

        m_srv_ufm_upg = copy.deepcopy(base_doc)
        m_srv_ufm_upg["servers"][0]["ufm"]["upgrade"]["target_version"] = "2.6.1-9"  # type: ignore[index]
        independent_mutations.append(("servers[0].ufm.upgrade", m_srv_ufm_upg))

        m_ufm_vip = copy.deepcopy(base_doc)
        m_ufm_vip["ufm"]["vip"] = "198.51.100.99"  # type: ignore[index]
        independent_mutations.append(("ufm.vip", m_ufm_vip))

        m_ufm_ha = copy.deepcopy(base_doc)
        m_ufm_ha["ufm"]["ha"]["primary_ip"] = "198.51.100.91"  # type: ignore[index]
        independent_mutations.append(("ufm.ha.primary_ip", m_ufm_ha))

        m_srv_ufm_vip = copy.deepcopy(base_doc)
        m_srv_ufm_vip["servers"][0]["ufm"]["vip"] = "198.51.100.99"  # type: ignore[index]
        independent_mutations.append(("servers[0].ufm.vip", m_srv_ufm_vip))

        m_srv_ufm_if = copy.deepcopy(base_doc)
        m_srv_ufm_if["servers"][0]["ufm"]["interfaces"]["alias"]["eth0"] = "eno8403"  # type: ignore[index]
        independent_mutations.append(("servers[0].ufm.interfaces", m_srv_ufm_if))

        m_no_ufm_or_srv = copy.deepcopy(base_doc)
        del m_no_ufm_or_srv["ufm"]
        del m_no_ufm_or_srv["servers"]
        independent_mutations.append(("remove entire ufm and servers[].ufm", m_no_ufm_or_srv))

        m_srv_map_ufm = copy.deepcopy(base_doc)
        m_srv_map_ufm["servers"] = {"ufm": {"version": "2.6.2-1", "vip": "198.51.100.55"}}
        independent_mutations.append(("mapping-form servers.ufm", m_srv_map_ufm))

        m_it = copy.deepcopy(base_doc)
        m_it["common"]["mgmt"]["issue-tracker"] = {  # type: ignore[index]
            "status": "enabled",
            "spreadsheet_id": "1A9IOa3jNXqDfh4B3cllI5q18f9FwMx8U4xQE2gIffO0",
        }
        independent_mutations.append(("common.mgmt.issue-tracker", m_it))

        m_bcm = copy.deepcopy(base_doc)
        m_bcm["common"]["mgmt"]["bcm"] = {  # type: ignore[index]
            "status": "enabled",
            "endpoint": "https://198.51.100.10:8081",
        }
        independent_mutations.append(("common.mgmt.bcm", m_bcm))

        m_trace = copy.deepcopy(base_doc)
        m_trace["common"]["mgmt"]["execution-trace"] = {  # type: ignore[index]
            "status": "enabled",
            "mode": "verbose",
            "max_mb": 512,
        }
        independent_mutations.append(("common.mgmt.execution-trace", m_trace))

        m_trace_removed = copy.deepcopy(base_doc)
        del m_trace_removed["common"]["mgmt"]["execution-trace"]  # type: ignore[index]
        independent_mutations.append(("remove execution-trace", m_trace_removed))

        for label, mutated in independent_mutations:
            with self.subTest(independent_mutation=label):
                got = project_contract.compute_global_yaml_domain_hashes(mutated)  # type: ignore[arg-type]
                self.assertEqual(
                    baseline["ztp_delivery_sha256"],
                    got["ztp_delivery_sha256"],
                    f"{label} MUST NOT change ztp_delivery_sha256",
                )
                self.assertNotEqual(
                    baseline["independent_ops_sha256"],
                    got["independent_ops_sha256"],
                    f"{label} MUST change independent_ops_sha256",
                )

        # Adding ufm: {upgrade: ...} from scratch when ufm was absent must NOT change ztp_delivery_sha256
        no_ufm_doc = copy.deepcopy(base_doc)
        del no_ufm_doc["ufm"]
        no_ufm_base = project_contract.compute_global_yaml_domain_hashes(no_ufm_doc)  # type: ignore[arg-type]
        only_ufm_upg = copy.deepcopy(no_ufm_doc)
        only_ufm_upg["ufm"] = {"upgrade": {"version": "2.6.2-1"}}
        only_ufm_upg_hashes = project_contract.compute_global_yaml_domain_hashes(only_ufm_upg)  # type: ignore[arg-type]
        self.assertEqual(no_ufm_base["ztp_delivery_sha256"], only_ufm_upg_hashes["ztp_delivery_sha256"])
        self.assertNotEqual(no_ufm_base["independent_ops_sha256"], only_ufm_upg_hashes["independent_ops_sha256"])

        # 2) Mutations that MUST ONLY change `ztp_delivery_sha256` (zero `independent_ops_sha256` drift):
        ztp_mutations: list[tuple[str, object]] = []

        z_ib_ver = copy.deepcopy(base_doc)
        z_ib_ver["switches"][2]["ib"]["version"] = "25-03-3000"  # type: ignore[index]
        ztp_mutations.append(("switches[ib].version", z_ib_ver))

        z_eth_ver = copy.deepcopy(base_doc)
        z_eth_ver["switches"][0]["eth"]["version"] = "5.17.0"  # type: ignore[index]
        ztp_mutations.append(("switches[eth].version", z_eth_ver))

        z_spx_ver = copy.deepcopy(base_doc)
        z_spx_ver["switches"][1]["spx"]["version"] = "5.20.0"  # type: ignore[index]
        ztp_mutations.append(("switches[spx].version", z_spx_ver))

        z_nvl_ver = copy.deepcopy(base_doc)
        z_nvl_ver["switches"][3]["nvl"]["version"] = "25.03.1000"  # type: ignore[index]
        ztp_mutations.append(("switches[nvl].version", z_nvl_ver))

        z_aaa = copy.deepcopy(base_doc)
        z_aaa["switches"][0]["eth"]["system"]["aaa"]["user"]["cumulus"]["full-name"] = "ops"  # type: ignore[index]
        ztp_mutations.append(("system.aaa", z_aaa))

        z_yaml_file = copy.deepcopy(base_doc)
        z_yaml_file["switches"][0]["eth"]["yaml-file"] = {"source": "external", "dir": "import-configs/eth"}  # type: ignore[index]
        ztp_mutations.append(("yaml-file", z_yaml_file))

        z_http = copy.deepcopy(base_doc)
        z_http["common"]["mgmt"]["http"]["port"] = 8088  # type: ignore[index]
        ztp_mutations.append(("common.mgmt.http", z_http))

        z_dhcp = copy.deepcopy(base_doc)
        z_dhcp["common"]["mgmt"]["dhcp-server"]["status"] = "disabled"  # type: ignore[index]
        ztp_mutations.append(("common.mgmt.dhcp-server", z_dhcp))

        z_ztp = copy.deepcopy(base_doc)
        z_ztp["common"]["mgmt"]["ztp"]["ztp_url_prefix"] = "/custom-ztp"  # type: ignore[index]
        ztp_mutations.append(("common.mgmt.ztp", z_ztp))

        z_dns = copy.deepcopy(base_doc)
        z_dns["common"]["switch"]["system"]["dns"]["server"] = ["198.51.100.53"]  # type: ignore[index]
        ztp_mutations.append(("common.dns", z_dns))

        z_tz = copy.deepcopy(base_doc)
        z_tz["common"]["switch"]["system"]["date-time"]["timezone"] = "Asia/Shanghai"  # type: ignore[index]
        ztp_mutations.append(("common.timezone", z_tz))

        z_thresh = copy.deepcopy(base_doc)
        z_thresh["common"]["thresholds"]["ber_warn"] = "1e-10"  # type: ignore[index]
        ztp_mutations.append(("common.thresholds", z_thresh))

        z_srv_non_ufm = copy.deepcopy(base_doc)
        z_srv_non_ufm["servers"][0]["mgmt_relay"] = {"ip": "198.51.100.77"}  # type: ignore[index]
        ztp_mutations.append(("servers[0].non_ufm_key", z_srv_non_ufm))

        for label, mutated in ztp_mutations:
            with self.subTest(ztp_mutation=label):
                got = project_contract.compute_global_yaml_domain_hashes(mutated)  # type: ignore[arg-type]
                self.assertNotEqual(
                    baseline["ztp_delivery_sha256"],
                    got["ztp_delivery_sha256"],
                    f"{label} MUST change ztp_delivery_sha256",
                )
                self.assertEqual(
                    baseline["independent_ops_sha256"],
                    got["independent_ops_sha256"],
                    f"{label} MUST NOT change independent_ops_sha256",
                )


class StorageBudgetObs4aTests(unittest.TestCase):
    """Deliverable 2: tools/storage_budget.py (`OBS-4a` B12 contract)."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="mk23a-budget-")
        self.addCleanup(self._tmp.cleanup)
        self.workdir = Path(self._tmp.name).resolve()
        os.chmod(self.workdir, 0o700)

    def test_storage_budget_is_pure_stdlib_and_cli_help_has_zero_side_effect(self) -> None:
        self.assertEqual(
            set(),
            _stdlib_only_imports(
                ROOT / "tools/storage_budget.py",
                {"cli_args", "project_contract", "project_loader", "tools"},
            ),
        )
        probe_dir = self.workdir / "untouched"
        res = subprocess.run(
            [sys.executable, "-B", str(ROOT / "tools/storage_budget.py"), "--help"],
            capture_output=True,
            text=True,
            check=False,
            env={**os.environ, "HTTP_TRACE": "verbose", "TMPDIR": str(self.workdir)},
        )
        self.assertEqual(0, res.returncode, res.stderr)
        self.assertIn("--project", res.stdout)
        self.assertIn("--json", res.stdout)
        self.assertFalse(probe_dir.exists())

        # -v / --verbose and abbreviated flags must exit 2
        for bad_flag in ("-v", "--verbose", "--proj=abc"):
            bad_res = subprocess.run(
                [sys.executable, "-B", str(ROOT / "tools/storage_budget.py"), bad_flag],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(2, bad_res.returncode)

    def test_hardlink_dedup_symlink_nonfollow_and_xdev_boundary(self) -> None:
        from tools import storage_budget

        # 1) Single-file reference allocation
        ref_dir = self.workdir / "ref"
        ref_dir.mkdir()
        payload = b"Z" * (64 * 1024)
        ref_file = ref_dir / "archive.tar.gz"
        ref_file.write_bytes(payload)
        ref_res = storage_budget.scan_directory_budget(ref_dir)
        self.assertEqual("ok", ref_res["status"])
        single_alloc = ref_res["allocated_bytes"]
        self.assertIsInstance(single_alloc, int)
        self.assertGreater(single_alloc, 0)

        # 2) Directory with 4 hardlinks to the same inode + symlink to outside 256 KiB target
        outside_dir = self.workdir / "outside"
        outside_dir.mkdir()
        outside_big = outside_dir / "huge.bin"
        outside_big.write_bytes(b"X" * (256 * 1024))

        scan_dir = self.workdir / "monitor"
        (scan_dir / "hourly").mkdir(parents=True)
        (scan_dir / "daily").mkdir(parents=True)
        (scan_dir / "inflight").mkdir(parents=True)
        orig = scan_dir / "hourly/20261219-1000.tar.gz"
        orig.write_bytes(payload)
        os.link(orig, scan_dir / "daily/20261219-1000.tar.gz")
        os.link(orig, scan_dir / "inflight/round1.tar.gz")
        os.link(orig, scan_dir / "inflight/round2.tar.gz")
        os.symlink(outside_big, scan_dir / "link-to-outside-file")
        os.symlink(outside_dir, scan_dir / "link-to-outside-dir")

        res = storage_budget.scan_directory_budget(scan_dir)
        self.assertEqual("ok", res["status"])
        self.assertEqual(3, res["dedup_hardlinks"])
        self.assertEqual(2, res["symlink_count"])
        # Symlink inode itself on some filesystems uses 0 blocks; total must NEVER include 4x hardlinks or 256KiB target!
        self.assertLess(res["allocated_bytes"], single_alloc * 2)
        self.assertGreaterEqual(res["allocated_bytes"], single_alloc)

        # Shared seen_inodes across two scan calls deduplicates cross-directory hardlinks too
        shared_seen: set[tuple[int, int]] = set()
        first = storage_budget.scan_directory_budget(scan_dir / "hourly", seen_inodes=shared_seen)
        second = storage_budget.scan_directory_budget(scan_dir / "daily", seen_inodes=shared_seen)
        self.assertEqual(single_alloc, first["allocated_bytes"])
        self.assertEqual(0, second["allocated_bytes"])
        self.assertEqual(1, second["dedup_hardlinks"])

        # 3) Cross-device `st_dev` boundary skip (`xdev=True`)
        xdev_root = self.workdir / "xdev_root"
        mounted_child = xdev_root / "other_fs"
        mounted_child.mkdir(parents=True)
        (mounted_child / "foreign.bin").write_bytes(b"M" * (128 * 1024))
        (xdev_root / "local.bin").write_bytes(payload)

        real_scandir = os.scandir
        root_dev = os.lstat(xdev_root).st_dev

        class _FakeMountEntry:
            def __init__(self, delegate: os.DirEntry[str]) -> None:
                self._d = delegate
                self.name = delegate.name
                self.path = delegate.path

            def stat(self, *, follow_symlinks: bool = False) -> os.stat_result:
                st = self._d.stat(follow_symlinks=follow_symlinks)
                if self.name == "other_fs":
                    vals = list(st)
                    vals[stat.ST_DEV] = root_dev + 999
                    return os.stat_result(vals)
                return st

        def _patched_scandir(p):
            ctx = real_scandir(p)
            if Path(p).resolve() != xdev_root.resolve():
                return ctx

            class _Wrap:
                def __enter__(self_inner):
                    entries = list(ctx.__enter__())
                    return [_FakeMountEntry(e) for e in entries]

                def __exit__(self_inner, *exc):
                    return ctx.__exit__(*exc)

            return _Wrap()

        with mock.patch("os.scandir", side_effect=_patched_scandir):
            xdev_res = storage_budget.scan_directory_budget(xdev_root)
        self.assertEqual("ok", xdev_res["status"])
        self.assertEqual(1, xdev_res["skipped_xdev"])
        self.assertEqual(single_alloc, xdev_res["allocated_bytes"])

    def test_timeout_max_entries_and_permission_error_return_unknown_never_zero(self) -> None:
        from tools import storage_budget

        tree_dir = self.workdir / "partial_tree"
        (tree_dir / "a").mkdir(parents=True)
        (tree_dir / "b").mkdir(parents=True)
        (tree_dir / "a/file1.bin").write_bytes(b"A" * 32768)
        (tree_dir / "b/file2.bin").write_bytes(b"B" * 32768)

        # 1) max_entries budget exceeded -> status == "unknown", allocated_bytes is None (never 0!)
        max_ent_res = storage_budget.scan_directory_budget(tree_dir, max_entries=2)
        self.assertEqual("unknown", max_ent_res["status"])
        self.assertIsNone(max_ent_res["allocated_bytes"])
        self.assertNotEqual(0, max_ent_res["allocated_bytes"])
        self.assertEqual("max_entries_exceeded", max_ent_res["reason"])
        self.assertIsInstance(max_ent_res["partial_allocated_bytes"], int)

        # 2) Monotonic clock timeout exceeded -> status == "unknown", allocated_bytes is None
        ticks = iter([100.0, 100.1, 125.0, 130.0])
        timeout_res = storage_budget.scan_directory_budget(
            tree_dir,
            timeout_sec=5.0,
            monotonic_fn=lambda: next(ticks, 200.0),
        )
        self.assertEqual("unknown", timeout_res["status"])
        self.assertIsNone(timeout_res["allocated_bytes"])
        self.assertEqual("timeout_exceeded", timeout_res["reason"])

        # 3) PermissionError -> status == "unknown", allocated_bytes is None
        if os.geteuid() != 0:
            locked = tree_dir / "b"
            os.chmod(locked, 0o000)
            self.addCleanup(lambda: os.chmod(locked, 0o700))
            perm_res = storage_budget.scan_directory_budget(tree_dir)
        else:
            with mock.patch("os.scandir", side_effect=PermissionError(errno.EACCES, "Permission denied")):
                perm_res = storage_budget.scan_directory_budget(tree_dir)
        self.assertEqual("unknown", perm_res["status"])
        self.assertIsNone(perm_res["allocated_bytes"])
        self.assertEqual("permission_denied", perm_res["reason"])
        self.assertGreater(perm_res["partial_allocated_bytes"], 0)

    def test_collect_project_storage_report_and_cli_json(self) -> None:
        from tools import storage_budget

        repo, proj = _make_day0_tree(self.workdir)
        (repo / "image").mkdir(parents=True, exist_ok=True)
        (repo / "image/cumulus.bin").write_bytes(b"I" * 16384)
        (repo / "firmware").mkdir(parents=True, exist_ok=True)
        (proj / "99-output-monitor/ethernet").mkdir(parents=True, exist_ok=True)
        (proj / "99-output-monitor/ethernet/s1.tar.gz").write_bytes(b"M" * 16384)
        (proj / "99-output-backup").mkdir(parents=True, exist_ok=True)
        (proj / "99-output-trace").mkdir(parents=True, exist_ok=True)
        (proj / "99-output-infra").mkdir(parents=True, exist_ok=True)
        (proj / "99-output-infra/infra.log").write_bytes(b"L" * 4096)

        report = storage_budget.collect_project_storage_report(repo, project_dir=proj)
        self.assertIn(report["status"], {"ok", "warn"})
        cats = report["categories"]
        for expected_cat in (
            "image",
            "firmware",
            "99-output-monitor",
            "99-output-backup",
            "99-output-trace",
            "logs",
        ):
            self.assertIn(expected_cat, cats)
            self.assertEqual("ok", cats[expected_cat]["status"])
        self.assertGreater(cats["image"]["allocated_bytes"], 0)
        self.assertGreater(cats["99-output-monitor"]["allocated_bytes"], 0)
        self.assertGreater(cats["logs"]["allocated_bytes"], 0)
        self.assertTrue(report["mountpoints"])
        self.assertGreater(report["mountpoints"][0]["avail_bytes"], 0)

        # Deterministic statvfs threshold checks (plenty of space -> ok; >= 85% full -> warn)
        plenty_vfs = os.statvfs_result((4096, 4096, 10_000_000, 8_000_000, 8_000_000, 1000, 900, 900, 0, 255))
        with mock.patch("os.statvfs", return_value=plenty_vfs):
            ok_rep = storage_budget.collect_project_storage_report(repo, project_dir=proj)
        self.assertEqual("ok", ok_rep["status"])
        self.assertFalse(ok_rep["mountpoints"][0]["low_space_warning"])

        tight_vfs = os.statvfs_result((4096, 4096, 10_000_000, 800_000, 800_000, 1000, 900, 900, 0, 255))
        with mock.patch("os.statvfs", return_value=tight_vfs):
            warn_rep = storage_budget.collect_project_storage_report(repo, project_dir=proj)
        self.assertEqual("warn", warn_rep["status"])
        self.assertTrue(warn_rep["mountpoints"][0]["low_space_warning"])

        cli_res = subprocess.run(
            [sys.executable, "-B", str(ROOT / "tools/storage_budget.py"), "-p", str(proj), "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(0, cli_res.returncode, cli_res.stderr)
        parsed = json.loads(cli_res.stdout)
        self.assertEqual(str(proj.resolve()), parsed["project_dir"])
        self.assertIn("99-output-trace", parsed["categories"])


class ExecTraceEt1AndEt2Tests(unittest.TestCase):
    """Deliverable 1: tools/exec_trace.py (`ET-1` + `ET-2`)."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="mk23a-trace-")
        self.addCleanup(self._tmp.cleanup)
        self.workdir = Path(self._tmp.name).resolve()
        os.chmod(self.workdir, 0o700)

    def tearDown(self) -> None:
        try:
            from tools import exec_trace
            exec_trace.reset_trace_for_testing()
        except Exception:
            pass

    def test_exec_trace_is_pure_stdlib_and_cli_help_and_retired_flags_behave(self) -> None:
        self.assertEqual(
            set(),
            _stdlib_only_imports(
                ROOT / "tools/exec_trace.py",
                {"cli_args", "project_contract", "project_loader", "tools"},
            ),
        )
        no_proj_trace = self.workdir / "should-not-exist"
        for sub_args in (["--help"], ["on", "--help"], ["off", "--help"], ["status", "--help"], ["report", "--help"], ["export", "--help"]):
            res = subprocess.run(
                [sys.executable, "-B", str(ROOT / "tools/exec_trace.py"), *sub_args],
                capture_output=True,
                text=True,
                check=False,
                env={
                    **os.environ,
                    "HTTP_TRACE": "verbose",
                    "HTTP_TRACE_NO_PROJECT_DIR": str(no_proj_trace),
                },
            )
            self.assertEqual(0, res.returncode, res.stderr)
            self.assertFalse(no_proj_trace.exists(), f"--help {sub_args} must have zero side effects")

        # Retired -v / --verbose and abbreviations exit 2
        for bad in (["-v", "status"], ["status", "--verbose"], ["export", "--anony"]):
            bad_res = subprocess.run(
                [sys.executable, "-B", str(ROOT / "tools/exec_trace.py"), *bad],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(2, bad_res.returncode)

    def test_three_tier_priority_off_light_verbose_and_dynamic_toggle(self) -> None:
        from tools import exec_trace

        repo, proj = _make_day0_tree(
            self.workdir,
            trace_yaml=(
                "    execution-trace:\n"
                "      status: enabled\n"
                "      mode: verbose\n"
                "      max_mb: 120\n"
            ),
        )
        trace_dir = proj / "99-output-trace"
        clean_env = {k: v for k, v in os.environ.items() if not k.startswith("HTTP_TRACE")}

        # Tier 3: 01-global.yaml enabled + verbose
        with mock.patch.dict(os.environ, clean_env, clear=True):
            pol = exec_trace.resolve_trace_policy(project_dir=proj, http_root=repo)
        self.assertEqual("verbose", pol["mode"])
        self.assertEqual("global_yaml", pol["source"])
        self.assertEqual(120, pol["max_mb"])

        # Tier 2: `exec_trace.py on --mode light -p proj` overrides Tier 3 verbose -> light
        on_res = subprocess.run(
            [sys.executable, "-B", str(ROOT / "tools/exec_trace.py"), "on", "--mode", "light", "-p", str(proj)],
            capture_output=True,
            text=True,
            check=False,
            env=clean_env,
        )
        self.assertEqual(0, on_res.returncode, on_res.stderr)
        self.assertEqual(0o700, stat.S_IMODE(trace_dir.lstat().st_mode))
        self.assertEqual(0o600, stat.S_IMODE((trace_dir / ".trace-mode").lstat().st_mode))

        with mock.patch.dict(os.environ, clean_env, clear=True):
            pol_t2 = exec_trace.resolve_trace_policy(project_dir=proj, http_root=repo)
        self.assertEqual("light", pol_t2["mode"])
        self.assertEqual("trace_mode", pol_t2["source"])

        # Tier 2: `exec_trace.py off -p proj` overrides Tier 3 enabled -> off!
        off_res = subprocess.run(
            [sys.executable, "-B", str(ROOT / "tools/exec_trace.py"), "off", "-p", str(proj)],
            capture_output=True,
            text=True,
            check=False,
            env=clean_env,
        )
        self.assertEqual(0, off_res.returncode, off_res.stderr)
        with mock.patch.dict(os.environ, clean_env, clear=True):
            pol_off = exec_trace.resolve_trace_policy(project_dir=proj, http_root=repo)
        self.assertEqual("off", pol_off["mode"])

        # Re-enable Tier 2 to verbose, then verify Tier 1 HTTP_TRACE=off / 0 / 1 / light overrides Tier 2!
        subprocess.run(
            [sys.executable, "-B", str(ROOT / "tools/exec_trace.py"), "on", "--mode", "verbose", "-p", str(proj)],
            capture_output=True,
            text=True,
            check=True,
            env=clean_env,
        )
        for env_val, expected_mode in (("off", "off"), ("0", "off"), ("1", "light"), ("light", "light"), ("verbose", "verbose")):
            with self.subTest(HTTP_TRACE=env_val), mock.patch.dict(
                os.environ, {**clean_env, "HTTP_TRACE": env_val}, clear=True
            ):
                pol_env = exec_trace.resolve_trace_policy(project_dir=proj, http_root=repo)
                self.assertEqual(expected_mode, pol_env["mode"])
                self.assertEqual("env", pol_env["source"])

        # Pre-project standalone mode (`HTTP_TRACE=1` with no project) works cleanly
        no_proj_dir = self.workdir / "standalone-trace"
        with mock.patch.dict(
            os.environ,
            {**clean_env, "HTTP_TRACE": "1", "HTTP_TRACE_NO_PROJECT_DIR": str(no_proj_dir)},
            clear=True,
        ):
            pol_noproj = exec_trace.resolve_trace_policy(project_dir=None, http_root=self.workdir / "empty-root")
            self.assertEqual("light", pol_noproj["mode"])
            self.assertEqual(no_proj_dir, Path(pol_noproj["trace_dir"]))

    def test_cross_chunk_streaming_scrubber_credentials_fd_and_fault_drop(self) -> None:
        from tools import exec_trace

        # Dynamically construct test secrets so repository text contains zero static secret literals
        sha512_secret = "$6$" + "saltsalt$" + ("K" * 86)
        sha256_secret = "$5$" + "s5salt$" + ("M" * 43)
        yescrypt_secret = "$y$" + "j9T$ysalt$" + ("Y" * 43)
        bcrypt_secret = "$2b$12$" + ("B" * 53)
        url_secret_pw = "Adm1nUrlS3cr3t99"
        url_with_creds = f"https://netops:{url_secret_pw}@198.51.100.10:8443/ufmRest/app/alarms"
        pem_body = "MIIEpAIBAAKCAQEAz9SyntheticPrivateKeyPayloadBlockData0123456789"
        pem_block = (
            "-----" + "BEGIN RSA " + "PRIVATE KEY-----\n"
            + pem_body + "\n"
            + "-----" + "END RSA " + "PRIVATE KEY-----"
        )
        bearer_tok = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.SyntheticBearerPayload"
        cli_pw = "CliPassw0rdS3cr3t"
        eth_pw = "EthJumpS3cr3t"
        bmc_pw = "BmcIpmiS3cr3t"
        ufm_pw = "UfmApplianceS3cr3t"
        api_key_val = "ApiKeyS3cr3t98765"
        json_priv_val = "JsonPrivKeySecretMaterial999"
        json_client_sec = "JsonClientSecretMaterial888"

        # 1) scrub_argv + zero --credentials-fd read
        r_fd, w_fd = os.pipe()
        self.addCleanup(lambda: os.close(r_fd))
        pipe_secret = b"PipeDescriptorSecretPayload\n"
        os.write(w_fd, pipe_secret)
        os.close(w_fd)

        raw_argv = [
            "upgrade.py",
            "--credentials-fd", str(r_fd),
            "--password", cli_pw,
            f"--eth-pass={eth_pw}",
            "--bmc-pass", bmc_pw,
            f"--ufm-pass={ufm_pw}",
            "--api-key", api_key_val,
            "--token", bearer_tok,
            url_with_creds,
        ]
        scrubbed_argv = exec_trace.scrub_argv(raw_argv)
        joined_argv = " ".join(scrubbed_argv)
        for forbidden in (cli_pw, eth_pw, bmc_pw, ufm_pw, api_key_val, bearer_tok, url_secret_pw):
            self.assertNotIn(forbidden, joined_argv)
        # Prove --credentials-fd pipe was NEVER read or drained!
        self.assertEqual(pipe_secret, os.read(r_fd, 128))

        # 2) Cross-chunk StreamingTraceScrubber splitting every secret across chunk boundaries
        emitted_chunks: list[str] = []
        scrubber = exec_trace.StreamingTraceScrubber(emitted_chunks.append, window_chars=128)

        stream_pieces = [
            "step1 hash=",
            sha512_secret[:6],          # "$6$sal"
            sha512_secret[6:] + " and ",
            sha256_secret[:5],
            sha256_secret[5:] + " ",
            yescrypt_secret[:6],
            yescrypt_secret[6:] + " ",
            bcrypt_secret[:8],
            bcrypt_secret[8:] + "\n",
            "fetching https://netops:",
            url_secret_pw + "@198.51.100.10:8443/ufmRest/app/alarms\n",
            "cmd --password",
            " " + cli_pw + " --secret=",
            eth_pw + "\n",
            "Authorization: Bearer ",
            bearer_tok[:12],
            bearer_tok[12:] + "\n",
            '{"private_key": "',
            json_priv_val + '", "client_secret": "',
            json_client_sec + '"}\n',
            pem_block[:14],             # "-----BEGIN RSA"
            pem_block[14:45],           # mid-header + body
            pem_block[45:] + "\ndone=passed\n",
        ]
        for piece in stream_pieces:
            scrubber.write(piece)
        scrubber.close()

        final_text = "".join(emitted_chunks)
        for secret_piece in (
            "saltsalt$",
            "K" * 20,
            "M" * 20,
            "Y" * 20,
            "B" * 20,
            url_secret_pw,
            cli_pw,
            eth_pw,
            bearer_tok[:16],
            json_priv_val,
            json_client_sec,
            pem_body[:16],
        ):
            self.assertNotIn(secret_piece, final_text)
        self.assertIn("198.51.100.10:8443/ufmRest/app/alarms", final_text)
        self.assertIn("done=passed", final_text)

        # 3) Fault-injected scrubber exception -> emits `[SCRUB-DROPPED]`, zero raw leak, no crash!
        dropped_out: list[str] = []

        def _broken_scrubber(_txt: str) -> str:
            raise RuntimeError("injected regex engine failure")

        fault_scrubber = exec_trace.StreamingTraceScrubber(
            dropped_out.append,
            scrubber_fn=_broken_scrubber,
        )
        fault_scrubber.write("raw-sensitive-" + cli_pw + "\n")
        fault_scrubber.close()
        dropped_joined = "".join(dropped_out)
        self.assertIn("[SCRUB-DROPPED]", dropped_joined)
        self.assertNotIn(cli_pw, dropped_joined)

        direct_dropped = exec_trace.scrub_trace_text(
            "raw-" + url_secret_pw,
            _scrubber_hook=_broken_scrubber,
        )
        self.assertIn("[SCRUB-DROPPED]", direct_dropped)
        self.assertNotIn(url_secret_pw, direct_dropped)

    def test_four_pool_quota_rotation_preserves_crashes_and_skips_live_writers(self) -> None:
        from tools import exec_trace

        trace_dir = self.workdir / "quota-trace"
        clean_env = {k: v for k, v in os.environ.items() if not k.startswith("HTTP_TRACE")}

        with mock.patch.dict(os.environ, {**clean_env, "HTTP_TRACE": "verbose"}, clear=True):
            # Create 2 crash snapshots first
            exec_trace.write_crash_snapshot(
                trace_dir,
                entry_script="11-load.py",
                argv=["11-load.py"],
                kind="exception",
                detail="Traceback: ValueError boom 1",
                rc=1,
            )
            exec_trace.write_crash_snapshot(
                trace_dir,
                entry_script="upgrade.py",
                argv=["upgrade.py"],
                kind="subprocess_timeout",
                detail="TimeoutExpired after 30s",
                rc=124,
            )
            self.assertEqual(2, len(list((trace_dir / "crashes").iterdir())))

            # Open 1 LIVE manual session that stays active during rotation!
            live_sess = exec_trace.TraceSession.start(
                caller_file=str(ROOT / "DAY0-Prepare/11-load.py"),
                argv=["11-load.py"],
                trace_dir=trace_dir,
                mode="verbose",
                max_mb=200,
                periodic=False,
                install_process_hooks=False,
            )
            self.addCleanup(live_sess.close)
            live_sess.write_console("live session output " + ("S" * 600) + "\n")
            live_dir = live_sess.session_dir
            self.assertIsNotNone(live_dir)
            assert live_dir is not None
            self.assertTrue((live_dir / ".active.lock").exists())

            # Create 4 completed manual sessions
            closed_session_dirs: list[Path] = []
            for idx in range(4):
                s = exec_trace.TraceSession.start(
                    caller_file=str(ROOT / "tools/hotfix.py"),
                    argv=["hotfix.py", f"--step-{idx}"],
                    trace_dir=trace_dir,
                    mode="verbose",
                    max_mb=200,
                    periodic=False,
                    install_process_hooks=False,
                )
                s.write_console(f"manual-{idx} " + ("M" * 1200) + "\n")
                assert s.session_dir is not None
                closed_session_dirs.append(s.session_dir)
                s.close(rc=0)

            # Flood `periodic/` with 12 rounds (each ~1.5KB)
            for idx in range(12):
                p = exec_trace.TraceSession.start(
                    caller_file=str(ROOT / "monitor/collector-cron.py"),
                    argv=["collector-cron.py"],
                    trace_dir=trace_dir,
                    mode="verbose",
                    max_mb=200,
                    periodic=True,
                    install_process_hooks=False,
                )
                p.write_console(f"periodic-{idx} " + ("P" * 1500) + "\n")
                p.close(rc=0)

            # Periodic pool count cap keeps <= 8, and both crashes remain untouched!
            self.assertLessEqual(len(list((trace_dir / "periodic").iterdir())), 8)
            self.assertEqual(2, len(list((trace_dir / "crashes").iterdir())))
            self.assertTrue(live_dir.exists())

            # Now enforce a tight byte quota (e.g. 12 KiB) where periodic must be evicted BEFORE sessions,
            # while crashes stay preserved!
            exec_trace.enforce_trace_quota(trace_dir, max_bytes=12 * 1024)
            self.assertEqual(0, len(list((trace_dir / "periodic").iterdir())), "periodic must be evicted first")
            self.assertEqual(2, len(list((trace_dir / "crashes").iterdir())), "crashes must be preserved")
            self.assertTrue(live_dir.exists(), "active live session must NEVER be deleted")

            # Now enforce an ultra-tight quota (512 bytes) that forces evicting all closed sessions & truncating metrics:
            # the LIVE open session holding `.active.lock` MUST STILL survive!
            exec_trace.enforce_trace_quota(trace_dir, max_bytes=512)
            self.assertTrue(live_dir.exists(), "active live session must survive even under extreme quota trim")
            for closed_d in closed_session_dirs:
                self.assertFalse(closed_d.exists(), "closed sessions should be evicted under 512B quota")

            live_sess.close(rc=0)
            self.assertEqual(0o700, stat.S_IMODE(trace_dir.lstat().st_mode))
            self.assertEqual(0o600, stat.S_IMODE((live_dir / "session.json").lstat().st_mode))

    def test_transparent_tee_and_strict_fail_open_on_readonly_and_enospc(self) -> None:
        from tools import exec_trace

        # 1) TeeTextStream proxies .fileno(), .isatty(), .encoding, .buffer, .flush()
        raw_buf = io.BytesIO()
        text_stream = io.TextIOWrapper(raw_buf, encoding="utf-8")
        mirrored: list[str] = []
        tee = exec_trace.TeeTextStream(text_stream, mirrored.append)
        self.assertEqual(text_stream.isatty(), tee.isatty())
        self.assertEqual(text_stream.encoding, tee.encoding)
        self.assertIs(text_stream.buffer, tee.buffer)
        with self.assertRaises(io.UnsupportedOperation):
            tee.fileno()  # exact delegation to underlying BytesIO-backed TextIOWrapper
        ipc_line = '{"task":"switch_collection","rc":0}\n'
        written = tee.write(ipc_line)
        tee.flush()
        self.assertEqual(len(ipc_line), written)
        self.assertEqual(ipc_line.encode("utf-8"), raw_buf.getvalue())
        self.assertEqual([ipc_line], mirrored)

        # 2) Subprocess strict Fail-Open on read-only directory: stdout JSON & custom exit code 42 preserved,
        # at most 1 `[TRACE-WARN]` line on stderr!
        ro_parent = self.workdir / "readonly-mount"
        ro_parent.mkdir(mode=0o500)
        self.addCleanup(lambda: os.chmod(ro_parent, 0o700))
        unwritable_trace = ro_parent / "blocked-trace"

        script = self.workdir / "json_worker.py"
        script.write_text(
            textwrap.dedent(
                f"""\
                import json, sys
                sys.path.insert(0, {str(ROOT)!r})
                from tools import exec_trace
                exec_trace.install_entrypoint_trace(__file__, sys.argv)
                with exec_trace.stage("emit_ipc"):
                    sys.stdout.write(json.dumps({{"ipc": "ok", "seq": 7}}, separators=(",", ":")) + "\\n")
                    sys.stdout.flush()
                sys.exit(42)
                """
            ),
            encoding="utf-8",
        )
        res = subprocess.run(
            [sys.executable, "-B", str(script)],
            capture_output=True,
            text=True,
            check=False,
            env={
                **os.environ,
                "HTTP_TRACE": "verbose",
                "HTTP_TRACE_NO_PROJECT_DIR": str(unwritable_trace),
            },
        )
        if os.geteuid() != 0:
            self.assertEqual(42, res.returncode)
            self.assertEqual('{"ipc":"ok","seq":7}\n', res.stdout)
            warn_lines = [ln for ln in res.stderr.splitlines() if "[TRACE-WARN]" in ln]
            self.assertEqual(1, len(warn_lines), res.stderr)

        # 3) In-process simulated ENOSPC mid-session -> <= 1 `[TRACE-WARN]`, zero exception escaped!
        enospc_dir = self.workdir / "enospc-trace"
        fake_err = io.StringIO()
        sess = exec_trace.TraceSession.start(
            caller_file=str(script),
            argv=["json_worker.py"],
            trace_dir=enospc_dir,
            mode="verbose",
            max_mb=200,
            periodic=False,
            install_process_hooks=False,
            stderr_stream=fake_err,
        )
        with mock.patch("os.write", side_effect=OSError(errno.ENOSPC, "No space left on device")):
            sess.write_console("line 1\n" * 200)
            sess.write_console("line 2\n" * 200)
            sess.close(rc=0)
        warns = [ln for ln in fake_err.getvalue().splitlines() if "[TRACE-WARN]" in ln]
        self.assertLessEqual(len(warns), 1)

    def test_parent_child_session_correlation_crash_capture_and_export_anonymize(self) -> None:
        repo, proj = _make_day0_tree(self.workdir)
        # Plant real project credential files to prove `export` NEVER bundles them!
        (proj / "cre.json").write_text('{"type":"service_account","client_email":"bot@example.invalid"}\n', encoding="utf-8")
        os.chmod(proj / "cre.json", 0o600)
        (proj / "bcm-admin.key").write_text("bcm-key-placeholder\n", encoding="utf-8")
        os.chmod(proj / "bcm-admin.key", 0o600)

        clean_env = {k: v for k, v in os.environ.items() if not k.startswith("HTTP_TRACE")}
        subprocess.run(
            [sys.executable, "-B", str(ROOT / "tools/exec_trace.py"), "on", "--mode", "verbose", "-p", str(proj)],
            capture_output=True,
            text=True,
            check=True,
            env=clean_env,
        )

        child_script = self.workdir / "child_step.py"
        child_script.write_text(
            textwrap.dedent(
                f"""\
                import os, sys
                sys.path.insert(0, {str(ROOT)!r})
                from tools import exec_trace
                exec_trace.install_entrypoint_trace(__file__, sys.argv, project_dir={str(proj)!r})
                with exec_trace.stage("child_validate"):
                    print("childprocessing host=oob-leaf-01 ip=198.51.100.11 mac=02:00:00:00:00:11")
                assert os.environ.get("HTTP_TRACE_SESSION_ID"), "parent session id must be inherited"
                """
            ),
            encoding="utf-8",
        )

        parent_pw = "ParentCliS3cr3t77"
        parent_script = self.workdir / "parent_load.py"
        parent_script.write_text(
            textwrap.dedent(
                f"""\
                import os, subprocess, sys
                sys.path.insert(0, {str(ROOT)!r})
                from tools import exec_trace
                sess = exec_trace.install_entrypoint_trace(__file__, sys.argv, project_dir={str(proj)!r})
                # Re-entrant idempotency check in same process:
                sess2 = exec_trace.install_entrypoint_trace(__file__, sys.argv, project_dir={str(proj)!r})
                assert sess is sess2
                assert os.environ.get("HTTP_TRACE_SESSION_ID") == sess.session_id
                with exec_trace.stage("spawn_child"):
                    cp = subprocess.run([sys.executable, "-B", {str(child_script)!r}], check=True)
                    exec_trace.record_subprocess(["child_step.py", "--password", {parent_pw!r}], returncode=cp.returncode, elapsed_ms=12)
                print("parent finished for oob-leaf-01 at 198.51.100.11")
                """
            ),
            encoding="utf-8",
        )

        p_res = subprocess.run(
            [sys.executable, "-B", str(parent_script), "--password", parent_pw],
            capture_output=True,
            text=True,
            check=False,
            env=clean_env,
        )
        self.assertEqual(0, p_res.returncode, p_res.stderr)

        # Also run a crashing script to populate crashes/ via real sys.excepthook
        crash_script = self.workdir / "crash_step.py"
        crash_script.write_text(
            textwrap.dedent(
                f"""\
                import sys
                sys.path.insert(0, {str(ROOT)!r})
                from tools import exec_trace
                exec_trace.install_entrypoint_trace(__file__, sys.argv, project_dir={str(proj)!r})
                raise RuntimeError("unexpected boom on oob-leaf-01")
                """
            ),
            encoding="utf-8",
        )
        c_res = subprocess.run(
            [sys.executable, "-B", str(crash_script)],
            capture_output=True,
            text=True,
            check=False,
            env=clean_env,
        )
        self.assertNotEqual(0, c_res.returncode)

        trace_dir = proj / "99-output-trace"
        # Plant a rogue .key file inside trace_dir to prove export defense-in-depth skips credential names!
        (trace_dir / "rogue.key").write_text("never-export\n", encoding="utf-8")

        sessions = sorted((trace_dir / "sessions").iterdir())
        self.assertGreaterEqual(len(sessions), 1)
        parent_sess_dir = next(d for d in sessions if "parent_load" in d.name)
        sess_doc = json.loads((parent_sess_dir / "session.json").read_text(encoding="utf-8"))
        self.assertNotIn(parent_pw, json.dumps(sess_doc))
        self.assertTrue(list((parent_sess_dir / "children").iterdir()), "child trace must attach under children/")
        self.assertTrue(sess_doc["children"], "parent session.json must summarize attached children")

        metrics = [
            json.loads(ln)
            for ln in (trace_dir / "metrics-30d.jsonl").read_text(encoding="utf-8").splitlines()
            if ln.strip()
        ]
        child_metric = next(m for m in metrics if "child_step" in m["script"])
        self.assertEqual(sess_doc["session_id"], child_metric["parent_id"])
        self.assertEqual(1, len(list((trace_dir / "crashes").iterdir())))

        # Verify `status --json` and `report --json`
        st_res = subprocess.run(
            [sys.executable, "-B", str(ROOT / "tools/exec_trace.py"), "status", "-p", str(proj), "--json"],
            capture_output=True,
            text=True,
            check=True,
            env=clean_env,
        )
        st_json = json.loads(st_res.stdout)
        self.assertEqual("verbose", st_json["effective_mode"])
        self.assertGreaterEqual(st_json["crashes_count"], 1)

        rep_res = subprocess.run(
            [sys.executable, "-B", str(ROOT / "tools/exec_trace.py"), "report", "-p", str(proj), "--json"],
            capture_output=True,
            text=True,
            check=True,
            env=clean_env,
        )
        rep_json = json.loads(rep_res.stdout)
        self.assertIn("scripts", rep_json)
        self.assertTrue(rep_json["crashes"])

        # Verify `export --anonymize -p proj -o bundle.tar.gz`
        bundle_path = self.workdir / "trace-bundle-test.tar.gz"
        exp_res = subprocess.run(
            [
                sys.executable,
                "-B",
                str(ROOT / "tools/exec_trace.py"),
                "export",
                "--anonymize",
                "-p",
                str(proj),
                "-o",
                str(bundle_path),
            ],
            capture_output=True,
            text=True,
            check=False,
            env=clean_env,
        )
        self.assertEqual(0, exp_res.returncode, exp_res.stderr)
        self.assertEqual(0o600, stat.S_IMODE(bundle_path.lstat().st_mode))

        with tarfile.open(bundle_path, "r:gz") as tf:
            names = tf.getnames()
            self.assertIn("trace-manifest.json", names)
            for n in names:
                base_n = Path(n).name.lower()
                self.assertNotEqual("cre.json", base_n)
                self.assertFalse(base_n.endswith(".key"), f"credential file leaked into export: {n}")
                self.assertFalse(base_n.endswith(".pem"), f"pem file leaked into export: {n}")
            manifest_raw = tf.extractfile("trace-manifest.json")
            assert manifest_raw is not None
            manifest = json.loads(manifest_raw.read().decode("utf-8"))
            self.assertIs(False, manifest["contains_project_credentials"])
            self.assertIs(True, manifest["anonymized"])

            for member in tf.getmembers():
                if not member.isfile() or member.name == "trace-manifest.json":
                    continue
                fh = tf.extractfile(member)
                assert fh is not None
                body = fh.read().decode("utf-8", errors="replace")
                self.assertNotIn(parent_pw, body)
                self.assertNotIn("oob-leaf-01", body, f"hostname not anonymized in {member.name}")
                self.assertNotIn("198.51.100.11", body, f"IP not anonymized in {member.name}")
                self.assertNotIn("02:00:00:00:00:11", body, f"MAC not anonymized in {member.name}")

    def test_r25_37_system_exit_returncode_fidelity_in_session_and_metrics(self) -> None:
        """R25-37: raise SystemExit(rc) and sys.exit(rc) must persist exact normalized rc to session & metrics."""
        repo, proj = _make_day0_tree(self.workdir, project_name="2026-mk25a-rc-site")
        trace_dir = proj / "99-output-trace"
        clean_env = {
            **{k: v for k, v in os.environ.items() if not k.startswith("HTTP_TRACE")},
            "HTTP_TRACE": "light",
        }

        cases = (
            ("ok_zero", "raise SystemExit(0)", 0),
            ("biz_fail_raise", "def cli():\n    return 1\nraise SystemExit(cli())", 1),
            ("argparse_two", "import argparse\np = argparse.ArgumentParser()\np.parse_args(['--unknown-flag'])", 2),
            ("string_exit", "raise SystemExit('missing required images')", 1),
            ("caught_then_ok", "try:\n    raise SystemExit(7)\nexcept SystemExit:\n    pass\nx = 0", 0),
        )
        for slug, body_code, expected_rc in cases:
            with self.subTest(case=slug):
                script = self.workdir / f"entry_{slug}.py"
                script.write_text(
                    "import sys\n"
                    f"sys.path.insert(0, {str(ROOT)!r})\n"
                    "from tools import exec_trace\n"
                    f"exec_trace.install_entrypoint_trace(__file__, sys.argv, project_dir={str(proj)!r})\n"
                    + body_code
                    + "\n",
                    encoding="utf-8",
                )
                cp = subprocess.run(
                    [sys.executable, "-B", str(script)],
                    capture_output=True,
                    text=True,
                    check=False,
                    env=clean_env,
                )
                self.assertEqual(expected_rc, cp.returncode, cp.stderr)
                sess_dirs = [d for d in (trace_dir / "sessions").iterdir() if f"entry_{slug}" in d.name]
                self.assertEqual(1, len(sess_dirs))
                sess_doc = json.loads((sess_dirs[0] / "session.json").read_text(encoding="utf-8"))
                self.assertEqual(expected_rc, sess_doc["rc"], f"{slug}: session.json rc mismatch")
                metrics_rows = [
                    json.loads(ln)
                    for ln in (trace_dir / "metrics-30d.jsonl").read_text(encoding="utf-8").splitlines()
                    if ln.strip()
                ]
                matching_metrics = [m for m in metrics_rows if m["session_id"] == sess_doc["session_id"]]
                self.assertEqual(1, len(matching_metrics))
                self.assertEqual(expected_rc, matching_metrics[0]["rc"], f"{slug}: metrics-30d.jsonl rc mismatch")

    def test_r26_07b_anonymizer_130k_collision_free_ips_and_operator_home_path_scrub(self) -> None:
        """R26-07b: `export --anonymize` maps >= 130,000 distinct IPs without modulo collision and scrubs operator/HOME/project paths."""
        import re
        from tools import exec_trace

        anon = exec_trace._TraceAnonymizer(None)
        ipv4_re = re.compile(r"^(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$")
        mapped_130k = []
        first_in = "10.1.1.1"
        for i in range(130_000):
            ip_in = f"10.{((i // (254 * 254)) % 250) + 1}.{((i // 254) % 254) + 1}.{(i % 254) + 1}"
            if i == 0:
                first_in = ip_in
            m = anon.transform(ip_in)
            if i in (0, 250, 65023, 65024, 129999):
                self.assertRegex(m, ipv4_re)
            mapped_130k.append(m)
        self.assertEqual(130_000, len(set(mapped_130k)))
        self.assertNotEqual(mapped_130k[0], mapped_130k[250])
        self.assertEqual(mapped_130k[0], anon.transform(first_in))
        self.assertEqual("127.0.0.1", anon.transform("127.0.0.1"))

        # End-to-end CLI `export --anonymize` workflow with 1,000 IPs + macOS/Linux/custom HOME operator paths
        _repo, proj = _make_day0_tree(self.workdir, project_name="2026-secret-customer-site")
        tdir = proj / "99-output-trace"
        sdir = tdir / "sessions/20261228T100000Z-demo"
        sdir.mkdir(parents=True, exist_ok=True)
        (tdir / ".trace-mode").write_text("on\n", encoding="utf-8")
        fake_home = self.workdir / "custom-op-home-secret99"
        fake_home.mkdir(parents=True, exist_ok=True)
        raw_1k = [f"172.25.{(i // 254) + 1}.{(i % 254) + 1}" for i in range(1000)]
        rows_txt = "\n".join(
            json.dumps({
                "seq": idx,
                "mgmt_ip": ip_v,
                "mac_cwd": "/Users/aliceOperator99/Desktop/http/run",
                "linux_cwd": "/home/bobOperator99/http/run",
                "home_dir": str(fake_home),
                "proj_path": str(proj),
            })
            for idx, ip_v in enumerate([*raw_1k, raw_1k[0]])
        ) + "\n"
        (tdir / "metrics-30d.jsonl").write_text(rows_txt, encoding="utf-8")
        (sdir / "session.json").write_text(
            json.dumps({"cwd": "/Users/aliceOperator99/work", "linux": "/home/bobOperator99/work", "home": str(fake_home)}),
            encoding="utf-8",
        )
        import site
        out_tar = self.workdir / "anon-1k.tar.gz"
        user_sp = site.getusersitepackages()
        sub_env = {**os.environ, "HOME": str(fake_home)}
        if user_sp and os.path.isdir(user_sp):
            sub_env["PYTHONPATH"] = f"{user_sp}:{sub_env.get('PYTHONPATH', '')}".rstrip(":")
        cp = subprocess.run(
            [sys.executable, "-B", str(ROOT / "tools/exec_trace.py"), "export", "--anonymize", "-p", str(proj), "-o", str(out_tar), "--json"],
            capture_output=True, text=True, check=False,
            env=sub_env,
        )
        self.assertEqual(0, cp.returncode, cp.stderr)
        self.assertEqual(0o600, stat.S_IMODE(out_tar.lstat().st_mode))
        seen_ips: list[str] = []
        with tarfile.open(out_tar, "r:gz") as tf:
            for mem in tf.getmembers():
                if not mem.isfile():
                    continue
                fh = tf.extractfile(mem)
                assert fh is not None
                txt = fh.read().decode("utf-8")
                self.assertNotIn("aliceOperator99", txt)
                self.assertNotIn("bobOperator99", txt)
                self.assertNotIn("custom-op-home-secret99", txt)
                self.assertNotIn("2026-secret-customer-site", txt)
                if mem.name.endswith("metrics-30d.jsonl"):
                    for ln in txt.splitlines():
                        if ln.strip():
                            seen_ips.append(json.loads(ln)["mgmt_ip"])
        self.assertEqual(1001, len(seen_ips))
        self.assertEqual(1000, len(set(seen_ips[:1000])))
        self.assertEqual(seen_ips[0], seen_ips[-1])
        self.assertNotEqual(seen_ips[0], seen_ips[250])


if __name__ == "__main__":
    unittest.main()
