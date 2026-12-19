#!/usr/bin/env python3
"""Tests for v3.1.22 Batch 3 WT-22-3B (`P2` Generic Ubuntu 24.04 Docker + `P4` 20L Host Load Receipt).

Covers:
  1. Root `Dockerfile`, root `.dockerignore`, and `docker/*` supervisor/rsyslog/logrotate contracts
     (Ubuntu 24.04 `linux/amd64`, dynamic `<HTTP_ROOT>`, `infra/dependencies.json` alignment,
     paired `/usr/local/lib/http-ztp/control{-auth,_auth}.py`, zero `infra/docker/*` or `R22-2`
     retired `activate.py` / `pinned_generation` / `deployment-source-manifest.json` dependencies).
  2. Direct Python unit tests for `docker/entrypoint.py` and `docker/healthcheck.py` (safe `--help`,
     `REQ23` strict CLI, dynamic `infra/apache/boundary.py` rendering & verification, `/etc/hosts`
     immutability).
  3. End-to-end `host-tools/deploy.sh` workflow tests with a stateful mock `docker` CLI shim across
     all 9 subcommands (`up|load|status|health|restart|archive|unload|down|logs`), UID ownership gate,
     auto `mkdir -p` `image/` & `firmware/`, dual `:ro` volume flags, single root `SHA256SUMS` &
     full `sha256:` image ID verification, standalone `spx` & `--no-upgrade` package validation,
     `archive --stop-services` `0600` output + `import-from-download.py` compatibility, and `P4`
     20-line host-side `docker-load-receipt.json` atomic `0600` write + credential redaction.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import site
import stat
import subprocess
import sys
import tarfile
import tempfile
import textwrap
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from test_cases.module_loader import load_script  # noqa: E402


DOCKERFILE_PATH = ROOT / "Dockerfile"
DOCKERIGNORE_PATH = ROOT / ".dockerignore"
ENTRYPOINT_PATH = ROOT / "docker/entrypoint.py"
HEALTHCHECK_PATH = ROOT / "docker/healthcheck.py"
SUPERVISORD_CONF_PATH = ROOT / "docker/supervisord.conf"
RSYSLOG_CONF_PATH = ROOT / "docker/rsyslog-dhcp.conf"
LOGROTATE_CONF_PATH = ROOT / "docker/logrotate-http-ztp.conf"
DEPLOY_SH_PATH = ROOT / "host-tools/deploy.sh"


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _write_minimal_project(
    project_dir: Path,
    *,
    ztp_prefix: str = "/ztp",
    include_spx: bool = False,
    include_nvl_upgrade: bool = False,
) -> None:
    project_dir.mkdir(parents=True, exist_ok=True)
    spx_block = ""
    if include_spx:
        spx_block = textwrap.dedent(
            """\
            - spx:
                version: 5.19.0
                yaml-file:
                  source: built-in
            """
        )
    nvl_upgrade_block = ""
    if include_nvl_upgrade:
        nvl_upgrade_block = textwrap.dedent(
            """\
                upgrade:
                  package_dir: /srv/http-ztp
                  packages:
                    os:
                      sub_dir: image
                      files:
                      - file: nvos-amd64-25.02.4347.bin
                        version: 25.02.4347
                    bios:
                      sub_dir: firmware
                      file: 0ACQF.cab
                      version: 0ACQF_01.04.0006
                    cpld:
                      sub_dir: firmware
                      burn:
                        file: CPLD_BURN_example.vme
                      refresh:
                        file: CPLD_REFRESH_example.vme
            """
        )
    global_yaml = (
        textwrap.dedent(
            f"""\
            schema_version: 2
            common:
              mgmt:
                issue-tracker:
                  status: disabled
                dhcp-server:
                  status: enabled
                  package: isc-dhcp-server
                http:
                  status: enabled
                  address:
                  - 198.51.100.80
                  http_root: /srv/http-ztp
                  package: apache2
                  port: 8080
                ztp:
                  status: enabled
                  ztp_url_prefix: {ztp_prefix}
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
            switches:
            - eth:
                version: 5.16.4
                yaml-file:
                  source: built-in
            """
        )
        + spx_block
        + textwrap.dedent(
            """\
            - nvl:
                version: 25.02.4347
            """
        )
        + ("\n".join("    " + ln if ln else "" for ln in nvl_upgrade_block.splitlines()) + "\n" if nvl_upgrade_block else "")
    )
    (project_dir / "01-global.yaml").write_text(global_yaml, encoding="utf-8")

    csv_header = (
        "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac,"
        "eth1_ip,netmask,eth1_gw,eth1_mac,lo_ip,"
        "vlan_id,svi_ip,netmask,vlan_ports,"
        "bgp_asn,bgp_ports,bond_ports,bond_type,bond_mac,peerlink_ports,vrl,"
        "evpn_vrf,evpn_l3vni,evpn_l3vlan,dhcp_relay,evpn_l2vni,evpn_l2vlan,svi_ip,netmask,vlan_ports,sn\n"
    )
    rows = [
        "eth-leaf01,eth,leaf,198.51.100.11,255.255.255.0,198.51.100.1,02:00:00:00:01:01,"
        "NA,NA,NA,NA,192.0.2.11,NA,NA,NA,NA,65001,NA,NA,NA,NA,NA,NA,NA,NA,NA,NA,NA,NA,NA,NA,NA,NA\n"
    ]
    if include_spx:
        rows.append(
            "spx-leaf01,spx,leaf,198.51.100.12,255.255.255.0,198.51.100.1,02:00:00:00:01:02,"
            "NA,NA,NA,NA,192.0.2.12,NA,NA,NA,NA,65002,NA,NA,NA,NA,NA,NA,NA,NA,NA,NA,NA,NA,NA,NA,NA,NA\n"
        )
    if include_nvl_upgrade:
        rows.append(
            "nvl-sw01,nvl,nvsw,198.51.100.21,255.255.255.0,198.51.100.1,02:00:00:00:01:21,"
            "NA,NA,NA,NA,NA,NA,NA,NA,NA,NA,NA,NA,NA,NA,NA,NA,NA,NA,NA,NA,NA,NA,NA,NA,NA,NA\n"
        )
    (project_dir / "02-devices_config.csv").write_text(csv_header + "".join(rows), encoding="utf-8")
    (project_dir / "02-dhcp-subnet_config.csv").write_text(
        "shared_network,subnet,netmask,range_start,range_end,routers,ztp_service_ip,cumulus_profile,nvos_ztp\n"
        "oob_net,198.51.100.0,255.255.255.0,198.51.100.100,198.51.100.200,198.51.100.1,198.51.100.80,oob,enabled\n",
        encoding="utf-8",
    )


def _populate_dummy_bin(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    header = b"#!/bin/sh\n# synthetic test image payload\n"
    path.write_bytes(header + b"0" * (1024 * 1024 + 64))


class DockerfileAndIgnoreContractTests(unittest.TestCase):
    """Static and structural contracts for root `Dockerfile`, `.dockerignore`, and `docker/*`."""

    def test_dockerfile_ubuntu2404_amd64_dependencies_and_zero_legacy_refs(self) -> None:
        self.assertTrue(DOCKERFILE_PATH.is_file(), "Root Dockerfile must exist")
        text = DOCKERFILE_PATH.read_text(encoding="utf-8")

        self.assertRegex(text, r"(?m)^FROM\s+--platform=linux/amd64\s+ubuntu:24\.04\b")
        self.assertIn("HTTP_ZTP_RUNTIME_BACKEND=supervisor", text)
        self.assertIn("HTTP_ZTP_ROOT=/srv/http-ztp", text)
        self.assertNotIn("WORKDIR /var/www/html", text)
        self.assertRegex(text, r"(?m)^WORKDIR\s+/srv/http-ztp\s*$")

        # Must reference canonical infra/requirements-issue-tracker-engine.txt, never infra/docker/*
        self.assertIn("infra/requirements-issue-tracker-engine.txt", text)
        self.assertIn("requirements-container-top-level.lock", text)
        for retired in (
            "infra/docker",
            "activate.py",
            "hostctl.py",
            "hostlock.py",
            "pinned_generation",
            "deployment-source-manifest.json",
            "apache-ztp.conf",
            "/etc/hosts",
        ):
            self.assertNotIn(retired, text, f"Retired reference {retired!r} must not appear in Dockerfile")

        # Paired control-auth installation (0755 wrapper + 0644 core)
        self.assertIn("/usr/local/lib/http-ztp/control-auth.py", text)
        self.assertIn("/usr/local/lib/http-ztp/control_auth.py", text)
        self.assertIn("docker/entrypoint.py", text)
        self.assertIn("docker/healthcheck.py", text)

        # Exact apt package alignment with infra/dependencies.json `apt_sets.container`
        deps_mod = load_script("deps_for_dockerfile_test", ROOT / "infra/deps.py")
        deps_table = json.loads((ROOT / "infra/dependencies.json").read_text(encoding="utf-8"))
        expected_apt = set(deps_table["apt_sets"]["container"]["packages"])
        actual_apt = set(deps_mod.dockerfile_apt_packages(text))
        self.assertEqual(expected_apt, actual_apt)

    def test_docker_config_files_and_executable_modes(self) -> None:
        for script_path in (ENTRYPOINT_PATH, HEALTHCHECK_PATH, DEPLOY_SH_PATH):
            self.assertTrue(script_path.is_file(), f"Missing executable: {script_path}")
            mode = stat.S_IMODE(script_path.lstat().st_mode)
            self.assertEqual(0o755, mode, f"{script_path} must be chmod 0755, got {oct(mode)}")

        for conf_path in (SUPERVISORD_CONF_PATH, RSYSLOG_CONF_PATH, LOGROTATE_CONF_PATH):
            self.assertTrue(conf_path.is_file(), f"Missing config: {conf_path}")
            conf_text = conf_path.read_text(encoding="utf-8")
            for retired in ("infra/docker", "activate.py", "hostctl.py", "/var/www/html"):
                self.assertNotIn(retired, conf_text, f"{conf_path} must not reference {retired!r}")

        sup_text = SUPERVISORD_CONF_PATH.read_text(encoding="utf-8")
        for prog in ("rsyslog", "logrotate", "apache2", "dhcpd", "ztp-monitor", "switch-collection", "manual-ztp"):
            self.assertIn(f"[program:{prog}]", sup_text)

    def test_dockerignore_excludes_projects_tests_secrets_outputs_and_legacy_docker(self) -> None:
        self.assertTrue(DOCKERIGNORE_PATH.is_file())
        lines = [
            ln.strip()
            for ln in DOCKERIGNORE_PATH.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        self.assertEqual("**", lines[0])
        for required_include in (
            "!docker/",
            "!docker/**",
            "!host-tools/",
            "!host-tools/**",
            "!DAY0-Prepare/*.py",
            "!DAY0-Prepare/template/",
            "!DAY0-Prepare/template/**",
            "!DAY0-Prepare/template/*.pub",
            "!requirements-container-top-level.lock",
        ):
            self.assertIn(required_include, lines)

        for required_exclude in (
            "infra/docker",
            "infra/docker/**",
            "**/project-files",
            "**/project-files/**",
            "**/99-output*",
            "**/99-output*/**",
            "*.tar.gz",
            "**/*.tar.gz",
            "image/*",
            "firmware/*",
            "apps/*/",
            "Finished-projects",
            "Finished-projects/**",
            "test_cases/",
            ".git/",
            "**/*.[pP][uU][bB]",
        ):
            self.assertIn(required_exclude, lines)

        # `*.pub` wildcard exclusion must precede `!DAY0-Prepare/template/*.pub`, while private/SSH `id_*`
        # and credential rules remain after the final `!` include so `DAY0-Prepare/template/id_ed25519.pub`
        # or `DAY0-Prepare/template/cre.json` are still denied!
        pub_deny_idx = lines.index("**/*.[pP][uU][bB]")
        pub_template_allow_idx = lines.index("!DAY0-Prepare/template/*.pub")
        self.assertLess(pub_deny_idx, pub_template_allow_idx)
        last_include = max(i for i, rule in enumerate(lines) if rule.startswith("!"))
        contract = load_script("contract_for_dockerignore_test", ROOT / "tools/project_contract.py")
        for cred_rule in contract.image_credential_docker_patterns():
            self.assertIn(cred_rule, lines)
            self.assertGreater(lines.index(cred_rule), last_include)


class ContainerEntrypointAndHealthcheckDirectTests(unittest.TestCase):
    """Direct tests of `docker/entrypoint.py` and `docker/healthcheck.py`."""

    def test_safe_help_and_req23_strict_cli_on_container_scripts(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wt223b-help-") as tmpdir:
            cwd = Path(tmpdir)
            for script in (ENTRYPOINT_PATH, HEALTHCHECK_PATH):
                res = subprocess.run(
                    [sys.executable, "-B", str(script), "--help"],
                    cwd=cwd,
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=15,
                )
                self.assertEqual(0, res.returncode, res.stderr)
                self.assertIn("usage:", res.stdout.casefold())
                self.assertEqual([], list(cwd.iterdir()))

                for bad_flag in ("-v", "--verbose"):
                    bad = subprocess.run(
                        [sys.executable, "-B", str(script), bad_flag],
                        cwd=cwd,
                        capture_output=True,
                        text=True,
                        check=False,
                        timeout=15,
                    )
                    self.assertEqual(2, bad.returncode)

    def test_dynamic_boundary_rendering_and_healthcheck_verification_without_touching_etc_hosts(self) -> None:
        entrypoint_mod = load_script("wt223b_entrypoint", ENTRYPOINT_PATH)
        healthcheck_mod = load_script("wt223b_healthcheck", HEALTHCHECK_PATH)
        boundary_mod = load_script("wt223b_boundary", ROOT / "infra/apache/boundary.py")

        with tempfile.TemporaryDirectory(prefix="wt223b-container-") as tmpdir:
            base = Path(tmpdir)
            fake_http_root = base / "srv/http-ztp"
            (fake_http_root / "infra/apache").mkdir(parents=True)
            shutil.copy2(ROOT / "infra/apache/boundary.py", fake_http_root / "infra/apache/boundary.py")
            for cgi_name in (
                "ztp-monitor-control.cgi",
                "switch-collection-control.cgi",
                "manual-ztp-control.cgi",
            ):
                (fake_http_root / "monitor").mkdir(parents=True, exist_ok=True)
                shutil.copy2(ROOT / "monitor" / cgi_name, fake_http_root / "monitor" / cgi_name)

            proj_dir = fake_http_root / "DAY0-Prepare/site-alpha"
            _write_minimal_project(proj_dir, ztp_prefix="/ztp-alpha", include_spx=True)
            os.symlink("site-alpha", fake_http_root / "DAY0-Prepare/activate-project")

            apache_conf = base / "etc/apache2/conf-enabled/http-ztp-public-boundary.conf"
            listeners_conf = base / "etc/apache2/conf-enabled/http-ztp-listeners.conf"
            cgi_dir = base / "usr/lib/cgi-bin"
            state_dir = base / "var/lib/http-ztp"
            fake_etc_hosts = base / "etc/hosts"
            fake_etc_hosts.parent.mkdir(parents=True, exist_ok=True)
            original_hosts = "127.0.0.1 localhost\n"
            fake_etc_hosts.write_text(original_hosts, encoding="utf-8")

            rendered_sha = entrypoint_mod.render_and_install_apache_configs(
                http_root=fake_http_root,
                project_dir=proj_dir,
                boundary_conf_path=apache_conf,
                listeners_conf_path=listeners_conf,
                cgi_bin_dir=cgi_dir,
            )

            expected_boundary = boundary_mod.render_apache_public_boundary(
                str(fake_http_root.resolve()),
                ztp_url_prefix="/ztp-alpha",
                spx_bootstrap=True,
            )
            self.assertEqual(expected_boundary, apache_conf.read_text(encoding="utf-8"))
            self.assertEqual(
                _sha256_bytes(expected_boundary.encode("utf-8")),
                rendered_sha,
            )
            listener_text = listeners_conf.read_text(encoding="utf-8")
            self.assertIn("Listen 198.51.100.80:8080", listener_text)
            self.assertIn("<VirtualHost 198.51.100.80:8080>", listener_text)
            self.assertEqual(original_hosts, fake_etc_hosts.read_text(encoding="utf-8"))

            # Healthcheck succeeds when boundary matches and supervisor reports healthy services
            state_dir.mkdir(parents=True, exist_ok=True)
            (state_dir / "active-runtime.json").write_text(
                json.dumps(
                    {
                        "active": True,
                        "project": "site-alpha",
                        "deployment_scope": "prod",
                        "services": ["apache2"],
                        "http_endpoints": ["198.51.100.80:8080"],
                    }
                )
                + "\n",
                encoding="utf-8",
            )

            def fake_runner(cmd, **_kwargs):
                argv = [str(x) for x in cmd]
                if argv[:2] == ["supervisorctl", "status"]:
                    out = (
                        "rsyslog                          RUNNING   pid 11, uptime 0:05:00\n"
                        "logrotate                        RUNNING   pid 12, uptime 0:05:00\n"
                        "apache2                          RUNNING   pid 21, uptime 0:04:00\n"
                        "dhcpd                            STOPPED   Not started\n"
                        "ztp-monitor                      STOPPED   Not started\n"
                        "switch-collection                STOPPED   Not started\n"
                        "manual-ztp                       STOPPED   Not started\n"
                    )
                    return subprocess.CompletedProcess(argv, 0, out, "")
                if "control-auth.py" in argv[0]:
                    if argv[1] == "status":
                        return subprocess.CompletedProcess(
                            argv, 0, '{"factory_records_active":true,"valid":true}\n', ""
                        )
                    return subprocess.CompletedProcess(argv, 0, "", "")
                if argv[0].endswith("apache2ctl") and argv[1] == "configtest":
                    return subprocess.CompletedProcess(argv, 0, "Syntax OK\n", "")
                return subprocess.CompletedProcess(argv, 0, "", "")

            with mock.patch.object(healthcheck_mod, "_probe_tcp_endpoint", return_value=None):
                report = healthcheck_mod.evaluate_container_health(
                    http_root=fake_http_root,
                    boundary_conf_path=apache_conf,
                    state_dir=state_dir,
                    require_active=True,
                    serving_only=False,
                    runner=fake_runner,
                )
            self.assertTrue(report["healthy"])
            self.assertEqual("site-alpha", report["active_project"])
            self.assertEqual(rendered_sha, report["boundary_sha256"])
            self.assertEqual(original_hosts, fake_etc_hosts.read_text(encoding="utf-8"))

            # Tampering with Apache boundary config causes healthcheck to fail closed immediately
            apache_conf.write_text(expected_boundary + "\n# unauthorized drift\n", encoding="utf-8")
            with self.assertRaisesRegex(healthcheck_mod.HealthCheckError, "Apache boundary"):
                healthcheck_mod.evaluate_container_health(
                    http_root=fake_http_root,
                    boundary_conf_path=apache_conf,
                    state_dir=state_dir,
                    require_active=True,
                    serving_only=True,
                    runner=fake_runner,
                )


class DeployShCliAndSubcommandsWorkflowTests(unittest.TestCase):
    """End-to-end `host-tools/deploy.sh` tests using a stateful mock `docker` CLI shim."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="wt223b-deploy-")
        self.base = Path(self._tmp.name).resolve()
        self.bin_dir = self.base / "bin"
        self.bin_dir.mkdir(parents=True)
        self.mock_state_file = self.base / "mock-docker-state.json"
        self.host_state_dir = self.base / "host-state"
        self.bundle_dir = self.base / "bundle"
        self.bundle_dir.mkdir(parents=True)
        self.image_id = "sha256:" + ("a1b2c3d4" * 8)
        self._install_mock_docker()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _install_mock_docker(self) -> None:
        shim = self.bin_dir / "docker"
        shim_code = f"""#!{sys.executable}
import json, os, shutil, subprocess, sys
from pathlib import Path

state_path = Path({str(self.mock_state_file)!r})
repo_root = Path({str(ROOT)!r})

if state_path.is_file():
    state = json.loads(state_path.read_text(encoding="utf-8"))
else:
    state = {{
        "calls": [],
        "image_present": True,
        "image_id": {self.image_id!r},
        "container": None,
        "health_rc": 0,
        "load_rc": 0,
        "services_stopped": False,
        "logs_text": "2026-12-19T12:00:00Z supervisord started\\n",
    }}

argv = sys.argv[1:]
state["calls"].append(argv)

def save():
    state_path.write_text(json.dumps(state, indent=2) + "\\n", encoding="utf-8")

if not argv:
    save()
    sys.exit(1)

cmd = argv[0]
if cmd == "info":
    save()
    print("Server Version: 27.3.1")
    sys.exit(0)

if cmd == "image" and len(argv) >= 2 and argv[1] == "inspect":
    save()
    if not state.get("image_present", True):
        sys.stderr.write("Error: No such image\\n")
        sys.exit(1)
    fmt = ""
    if "--format" in argv:
        fmt = argv[argv.index("--format") + 1]
    elif "-f" in argv:
        fmt = argv[argv.index("-f") + 1]
    if "Id" in fmt:
        print(state["image_id"])
    else:
        print(json.dumps([{{"Id": state["image_id"]}}]))
    sys.exit(0)

if cmd == "load":
    state["image_present"] = True
    save()
    print("Loaded image: http-ztp:ubuntu-24.04")
    sys.exit(0)

if cmd == "run":
    mounts = []
    labels = {{}}
    envs = {{}}
    i = 1
    name = "http-ztp"
    image = argv[-1]
    while i < len(argv):
        tok = argv[i]
        if tok in ("-v", "--volume") and i + 1 < len(argv):
            mounts.append(argv[i + 1])
            i += 2
            continue
        if tok in ("-e", "--env") and i + 1 < len(argv):
            k, _, v = argv[i + 1].partition("=")
            envs[k] = v
            i += 2
            continue
        if tok == "--label" and i + 1 < len(argv):
            k, _, v = argv[i + 1].partition("=")
            labels[k] = v
            i += 2
            continue
        if tok == "--name" and i + 1 < len(argv):
            name = argv[i + 1]
            i += 2
            continue
        i += 1
    state["container"] = {{
        "name": name,
        "running": True,
        "image": image,
        "image_id": state["image_id"],
        "mounts": mounts,
        "labels": labels,
        "envs": envs,
    }}
    state["services_stopped"] = False
    save()
    print("cid-mock-123456")
    sys.exit(0)

if cmd == "inspect":
    save()
    c = state.get("container")
    if not c:
        sys.stderr.write("Error: No such object: http-ztp\\n")
        sys.exit(1)
    fmt = ""
    if "--format" in argv:
        fmt = argv[argv.index("--format") + 1]
    elif "-f" in argv:
        fmt = argv[argv.index("-f") + 1]
    if fmt == "{{{{.State.Running}}}}":
        print("true" if c["running"] else "false")
    elif fmt == "{{{{.Image}}}}":
        print(c["image_id"])
    elif "com.nvidia.http-ztp.managed" in fmt:
        print(c["labels"].get("com.nvidia.http-ztp.managed", ""))
    elif "com.nvidia.http-ztp.host-project-dir" in fmt:
        print(c["labels"].get("com.nvidia.http-ztp.host-project-dir", ""))
    elif "com.nvidia.http-ztp.project" in fmt:
        print(c["labels"].get("com.nvidia.http-ztp.project", ""))
    else:
        print(json.dumps([{{
            "Name": "/" + c["name"],
            "Image": c["image_id"],
            "State": {{"Running": c["running"], "Status": "running" if c["running"] else "exited"}},
            "Config": {{"Labels": c["labels"], "Image": c["image"]}},
            "Mounts": [{{"Spec": m}} for m in c["mounts"]],
        }}]))
    sys.exit(0)

if cmd == "restart":
    c = state.get("container")
    if not c:
        save()
        sys.exit(1)
    c["running"] = True
    save()
    print(c["name"])
    sys.exit(0)

if cmd == "rm":
    if state.get("container"):
        state["container"] = None
    save()
    print("http-ztp")
    sys.exit(0)

if cmd == "logs":
    save()
    sys.stdout.write(state.get("logs_text", ""))
    sys.exit(0)

if cmd == "cp":
    src, dst = argv[1], argv[2]
    if ":" in src:
        _, cpath = src.split(":", 1)
        shutil.copy2(cpath, dst)
    save()
    sys.exit(0)

if cmd == "exec":
    c = state.get("container")
    if not c or not c["running"]:
        save()
        sys.stderr.write("Error: container is not running\\n")
        sys.exit(1)
    # Strip docker exec options to find container command
    idx = 1
    while idx < len(argv):
        t = argv[idx]
        if t in ("-e", "--env", "-u", "--user", "-w", "--workdir"):
            idx += 2
            continue
        if t.startswith("-"):
            idx += 1
            continue
        break
    # argv[idx] is container name
    sub = argv[idx + 1:]
    joined = " ".join(sub)
    if "stop-control-services" in joined:
        state["services_stopped"] = True
        save()
        sys.exit(0)
    if "11-load.py" in joined:
        rc = int(state.get("load_rc", 0))
        save()
        if rc != 0:
            sys.stderr.write("[ERROR] simulated 11-load failure\\n")
        else:
            print("[OK] simulated 11-load completed")
        sys.exit(rc)
    if "healthcheck.py" in joined:
        rc = int(state.get("health_rc", 0))
        save()
        if rc != 0:
            sys.stderr.write("[ERROR] unhealthy ZTP container: simulated failure\\n")
        else:
            print(json.dumps({{"healthy": True, "active_project": c["labels"].get("com.nvidia.http-ztp.project", "")}}))
        sys.exit(rc)
    if "tar-for-download.py" in joined:
        out_idx = sub.index("-o") + 1 if "-o" in sub else sub.index("--output") + 1
        container_out = Path(sub[out_idx])
        container_out.parent.mkdir(parents=True, exist_ok=True)
        host_proj = Path(c["labels"]["com.nvidia.http-ztp.host-project-dir"])
        # Build real tar-for-download archive in an isolated temp workspace containing host_proj
        tmp_ws = Path({str(self.base)!r}) / "tar-ws"
        day0 = tmp_ws / "DAY0-Prepare"
        day0.mkdir(parents=True, exist_ok=True)
        target_proj = day0 / host_proj.name
        if target_proj.exists():
            shutil.rmtree(target_proj)
        shutil.copytree(host_proj, target_proj)
        ws_tools = tmp_ws / "tools"
        ws_tools.mkdir(parents=True, exist_ok=True)
        for py_f in (repo_root / "tools").glob("*.py"):
            shutil.copy2(py_f, ws_tools / py_f.name)
        for sub_d in ("infra", "ztp", "monitor", "ethernet", "infiniband", "nvlink"):
            dst_d = tmp_ws / sub_d
            if not dst_d.exists():
                os.symlink(repo_root / sub_d, dst_d)
        act = day0 / "activate-project"
        if act.is_symlink() or act.exists():
            act.unlink()
        os.symlink(host_proj.name, act)
        container_env = dict(os.environ)
        container_env["HTTP_ROOT"] = str(tmp_ws)
        container_env["PYTHONPATH"] = {site.getusersitepackages()!r}
        res = subprocess.run(
            [sys.executable, "-B", str(ws_tools / "tar-for-download.py"),
             "-p", host_proj.name, "-o", str(container_out), "--overwrite", "--yes"],
            cwd=tmp_ws,
            env=container_env,
            capture_output=True,
            text=True,
            check=False,
        )
        save()
        sys.stdout.write(res.stdout)
        sys.stderr.write(res.stderr)
        sys.exit(res.returncode)
    if "supervisorctl" in joined and "status" in joined:
        save()
        print("apache2                          RUNNING   pid 21, uptime 0:10:00")
        print("dhcpd                            RUNNING   pid 22, uptime 0:10:00")
        sys.exit(0)
    save()
    sys.exit(0)

save()
sys.exit(0)
"""
        shim.write_text(shim_code, encoding="utf-8")
        shim.chmod(0o755)

    def _read_mock_state(self) -> dict:
        if not self.mock_state_file.is_file():
            return {"calls": []}
        return json.loads(self.mock_state_file.read_text(encoding="utf-8"))

    def _write_mock_state(self, updates: dict) -> None:
        current = {
            "calls": [],
            "image_present": True,
            "image_id": self.image_id,
            "container": None,
            "health_rc": 0,
            "load_rc": 0,
            "services_stopped": False,
            "logs_text": "2026-12-19T12:00:00Z supervisord started\n",
        }
        if self.mock_state_file.is_file():
            current.update(json.loads(self.mock_state_file.read_text(encoding="utf-8")))
        current.update(updates)
        self.mock_state_file.write_text(json.dumps(current, indent=2) + "\n", encoding="utf-8")

    def _run_deploy(
        self,
        args: list[str],
        *,
        cwd: Path | None = None,
        extra_env: dict[str, str] | None = None,
        input_text: str | None = None,
    ) -> subprocess.CompletedProcess[str]:
        env = {
            "PATH": f"{self.bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}",
            "HOME": str(self.base),
            "LC_ALL": "C",
            "LANG": "C",
            "HTTP_ZTP_HOST_STATE_DIR": str(self.host_state_dir),
            "HTTP_ZTP_BUNDLE_ROOT": str(self.bundle_dir),
        }
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            ["bash", str(DEPLOY_SH_PATH), *args],
            cwd=cwd or self.base,
            env=env,
            input=input_text,
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )

    def test_help_zero_side_effects_and_req23_flag_rejections(self) -> None:
        empty_cwd = self.base / "clean-cwd"
        empty_cwd.mkdir()
        for help_args in (
            ["--help"],
            ["-h"],
            ["up", "--help"],
            ["load", "--help"],
            ["archive", "-h"],
        ):
            res = self._run_deploy(help_args, cwd=empty_cwd)
            self.assertEqual(0, res.returncode, res.stderr)
            self.assertIn("usage:", res.stdout.casefold())
            self.assertFalse(self.mock_state_file.exists(), "docker must not be called on --help")
            self.assertFalse(self.host_state_dir.exists(), "state dir must not be created on --help")
            self.assertEqual([], list(empty_cwd.iterdir()))

        # REQ23 retired / forbidden flags exit 2 before touching Docker or state
        for bad_args in (
            ["-v"],
            ["--verbose"],
            ["up", "--verbose"],
            ["up", "-p", "site-a"],
            ["up", "--project", "site-a"],
            ["up", "--scope", "prod"],
            ["load", "--type", "prod"],
            ["archive", "--force"],
            ["archive", "--full-workspace"],
        ):
            res = self._run_deploy(bad_args, cwd=empty_cwd)
            self.assertEqual(2, res.returncode, f"Expected exit 2 for {bad_args}, got {res.returncode}")
            self.assertFalse(self.mock_state_file.exists())

    def test_uid_ownership_gate_auto_mkdir_and_dual_ro_volume_mounts(self) -> None:
        proj = self.base / "projects/2099-site-prod"
        _write_minimal_project(proj, include_spx=True, include_nvl_upgrade=True)

        # Foreign operator UID mismatch rejected
        foreign = self._run_deploy(
            ["up", "--project-dir", str(proj), "--no-upgrade"],
            extra_env={"SUDO_UID": "99999", "SUDO_GID": "99999"},
        )
        self.assertNotEqual(0, foreign.returncode)
        self.assertIn("UID", foreign.stderr)

        # Root UID 0 rejected
        root_owned = self._run_deploy(
            ["up", "--project-dir", str(proj), "--no-upgrade"],
            extra_env={"SUDO_UID": "0", "SUDO_GID": "0"},
        )
        self.assertNotEqual(0, root_owned.returncode)
        self.assertIn("root", root_owned.stderr.casefold())

        # Without --no-upgrade: missing eth + standalone spx + nvl upgrade packages must fail closed
        missing_pkg = self._run_deploy(["up", "--project-dir", str(proj)])
        self.assertNotEqual(0, missing_pkg.returncode)
        self.assertIn("cumulus-linux-5.19.0-mlx-amd64.bin", missing_pkg.stderr)

        # With --no-upgrade: succeeds without .bin files AND auto-creates image/ and firmware/
        self.assertFalse((proj / "image").exists())
        self.assertFalse((proj / "firmware").exists())
        ok_noup = self._run_deploy(["up", "--project-dir", str(proj), "--deployment-scope", "prod", "--no-upgrade"])
        self.assertEqual(0, ok_noup.returncode, ok_noup.stderr)
        self.assertTrue((proj / "image").is_dir())
        self.assertTrue((proj / "firmware").is_dir())

        state = self._read_mock_state()
        mounts = state["container"]["mounts"]
        resolved_proj = str(proj.resolve())
        expected_rw = f"{resolved_proj}:/srv/http-ztp/DAY0-Prepare/2099-site-prod:rw"
        expected_ro_mounts = [
            f"{resolved_proj}/image:/srv/http-ztp/image:ro",
            f"{resolved_proj}/image:/srv/http-ztp/DAY0-Prepare/2099-site-prod/image:ro",
            f"{resolved_proj}/firmware:/srv/http-ztp/firmware:ro",
            f"{resolved_proj}/firmware:/srv/http-ztp/DAY0-Prepare/2099-site-prod/firmware:ro",
        ]
        self.assertIn(expected_rw, mounts)
        rw_index = mounts.index(expected_rw)
        for ro_spec in expected_ro_mounts:
            self.assertIn(ro_spec, mounts)
            self.assertGreater(mounts.index(ro_spec), rw_index, f"{ro_spec} must overlay after :rw project mount")
        for m in mounts:
            self.assertNotIn("/etc/hosts", m)

        # Populate all declared OS + standalone SPX + NVL upgrade packages -> full `up` without --no-upgrade passes!
        _populate_dummy_bin(proj / "image/cumulus-linux-5.16.4-mlx-amd64.bin")
        _populate_dummy_bin(proj / "image/cumulus-linux-5.19.0-mlx-amd64.bin")
        _populate_dummy_bin(proj / "image/nvosv25.02.4347amd64.bin")
        _populate_dummy_bin(proj / "image/nvos-amd64-25.02.4347.bin")
        (proj / "firmware/0ACQF.cab").write_bytes(b"CAB-FIRMWARE-PAYLOAD")
        (proj / "firmware/CPLD_BURN_example.vme").write_bytes(b"VME-BURN-PAYLOAD")
        (proj / "firmware/CPLD_REFRESH_example.vme").write_bytes(b"VME-REFRESH-PAYLOAD")

        ok_full = self._run_deploy(["up", "--project-dir", str(proj), "--deployment-scope", "prod"])
        self.assertEqual(0, ok_full.returncode, ok_full.stderr)

    def test_single_root_sha256sums_and_image_id_tamper_rejection(self) -> None:
        proj = self.base / "projects/site-sha"
        _write_minimal_project(proj)

        # Build a synthetic Docker image tar with manifest.json binding Config `<hex>.json`
        cfg_hex = self.image_id.split(":", 1)[1]
        img_tar = self.bundle_dir / "http-ztp-ubuntu2404-amd64.tar"
        with tarfile.open(img_tar, "w") as tf:
            manifest_bytes = json.dumps(
                [{"Config": f"blobs/sha256/{cfg_hex}", "RepoTags": ["http-ztp:ubuntu-24.04"]}]
            ).encode("utf-8")
            ti = tarfile.TarInfo("manifest.json")
            ti.size = len(manifest_bytes)
            tf.addfile(ti, io.BytesIO(manifest_bytes))

        tar_sha = _sha256_bytes(img_tar.read_bytes())
        sha_sums = self.bundle_dir / "SHA256SUMS"
        sha_sums.write_text(
            f"# image-id: {self.image_id}\n{tar_sha}  {img_tar.name}\n",
            encoding="utf-8",
        )
        self._write_mock_state({"image_present": False, "image_id": self.image_id})

        res_ok = self._run_deploy(["up", "--project-dir", str(proj), "--no-upgrade"])
        self.assertEqual(0, res_ok.returncode, res_ok.stderr)
        calls = self._read_mock_state()["calls"]
        self.assertTrue(any(c and c[0] == "load" for c in calls))

        # Tamper with image tar bytes -> SHA256SUMS fails closed BEFORE docker load/run!
        img_tar.write_bytes(img_tar.read_bytes() + b"tamper")
        self._write_mock_state({"calls": [], "image_present": False, "container": None})
        res_tamper = self._run_deploy(["up", "--project-dir", str(proj), "--no-upgrade"])
        self.assertNotEqual(0, res_tamper.returncode)
        calls_after_tamper = self._read_mock_state()["calls"]
        self.assertFalse(any(c and c[0] in ("load", "run") for c in calls_after_tamper))

        # Restore valid SHA256SUMS, but mock daemon returns wrong sha256: image ID -> rejected BEFORE docker run!
        sha_sums.write_text(
            f"# image-id: {self.image_id}\n{_sha256_bytes(img_tar.read_bytes())}  {img_tar.name}\n",
            encoding="utf-8",
        )
        wrong_id = "sha256:" + ("f" * 64)
        self._write_mock_state({"calls": [], "image_present": True, "image_id": wrong_id, "container": None})
        res_wrong_id = self._run_deploy(["up", "--project-dir", str(proj), "--no-upgrade"])
        self.assertNotEqual(0, res_wrong_id.returncode)
        self.assertIn("sha256", res_wrong_id.stderr.casefold())
        self.assertFalse(any(c and c[0] == "run" for c in self._read_mock_state()["calls"]))

    def test_all_nine_subcommands_p4_receipt_redaction_and_archive_modes(self) -> None:
        proj = self.base / "projects/site-e2e"
        _write_minimal_project(proj)

        # 1) up
        up_res = self._run_deploy(["up", "--project-dir", str(proj), "--deployment-scope", "prod", "--no-upgrade"])
        self.assertEqual(0, up_res.returncode, up_res.stderr)

        # 2) load fails if healthcheck fails -> NO host receipt written
        receipt_path = self.host_state_dir / "docker-load-receipt.json"
        self._write_mock_state({"health_rc": 1})
        bad_load = self._run_deploy(["load", "--deployment-scope", "prod", "--no-upgrade"])
        self.assertNotEqual(0, bad_load.returncode)
        self.assertFalse(receipt_path.exists())

        # 3) load succeeds + P4 20-line host receipt written with 0600 mode and secret redaction
        self._write_mock_state({"health_rc": 0, "load_rc": 0})
        caller_dir = self.base / "operator-workdir"
        caller_dir.mkdir()
        load_res = self._run_deploy(
            [
                "load",
                "--project-dir",
                str(proj),
                "--deployment-scope",
                "prod",
                "--no-upgrade",
                "--import-configs",
                "socks5h://ops:placeholder@198.51.100.10:1080",
            ],
            cwd=caller_dir,
        )
        self.assertEqual(0, load_res.returncode, load_res.stderr)
        self.assertTrue(receipt_path.is_file())
        self.assertEqual(0o600, stat.S_IMODE(receipt_path.lstat().st_mode))

        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        self.assertEqual(str(caller_dir.resolve()), receipt["cwd"])
        self.assertEqual(str(proj.resolve()), receipt["project_dir"])
        self.assertEqual(self.image_id, receipt["image_sha256"])
        self.assertTrue(receipt["timestamp"].endswith("Z"))
        serialized_receipt = json.dumps(receipt)
        self.assertNotIn("placeholder", serialized_receipt)
        self.assertIn("<REDACTED>", serialized_receipt)

        # 4) status displays container status and P4 load receipt (both text & --json)
        st_res = self._run_deploy(["status"])
        self.assertEqual(0, st_res.returncode, st_res.stderr)
        self.assertIn(str(proj.resolve()), st_res.stdout)
        self.assertIn(self.image_id, st_res.stdout)

        st_json_res = self._run_deploy(["status", "--json"])
        self.assertEqual(0, st_json_res.returncode, st_json_res.stderr)
        st_payload = json.loads(st_json_res.stdout)
        self.assertEqual(self.image_id, st_payload["load_receipt"]["image_sha256"])

        # 5) health & restart & logs
        hl_res = self._run_deploy(["health", "--require-active"])
        self.assertEqual(0, hl_res.returncode, hl_res.stderr)
        rs_res = self._run_deploy(["restart", "--yes"])
        self.assertEqual(0, rs_res.returncode, rs_res.stderr)
        lg_res = self._run_deploy(["logs", "--tail", "20"])
        self.assertEqual(0, lg_res.returncode, lg_res.stderr)
        self.assertIn("supervisord started", lg_res.stdout)

        # 6) archive: online hot backup vs --stop-services archive (both 0600 + import-from-download verified)
        hot_out = self.base / "backups/hot-backup.tar.gz"
        arch_hot = self._run_deploy(["archive", "-o", str(hot_out), "--yes"])
        self.assertEqual(0, arch_hot.returncode, arch_hot.stderr)
        self.assertEqual(0o600, stat.S_IMODE(hot_out.lstat().st_mode))
        self.assertFalse(self._read_mock_state()["services_stopped"])
        with tarfile.open(hot_out, "r:gz") as tf:
            hot_manifest = json.loads(tf.extractfile("archive-manifest.json").read().decode("utf-8"))
        self.assertFalse(hot_manifest["services_stopped_before_archive"])
        self.assertEqual("online-hot-backup", hot_manifest["archive_mode"])

        stop_out = self.base / "backups/stopped-archive.tar.gz"
        arch_stop = self._run_deploy(["archive", "--stop-services", "-o", str(stop_out), "--yes"])
        self.assertEqual(0, arch_stop.returncode, arch_stop.stderr)
        self.assertEqual(0o600, stat.S_IMODE(stop_out.lstat().st_mode))
        self.assertTrue(self._read_mock_state()["services_stopped"])
        with tarfile.open(stop_out, "r:gz") as tf:
            stop_manifest = json.loads(tf.extractfile("archive-manifest.json").read().decode("utf-8"))
        self.assertTrue(stop_manifest["services_stopped_before_archive"])
        self.assertEqual("stopped-services", stop_manifest["archive_mode"])

        # Verify `import-from-download.py` accepts the Docker stopped-services archive cleanly
        import_mod = load_script("wt223b_import_verify", ROOT / "tools/import-from-download.py")
        with tarfile.open(stop_out, "r:gz") as tf:
            verified_manifest = import_mod.verify_download_archive_manifest(
                tf, tf.getmembers(), 64 * 1024 * 1024
            )
        self.assertIsNotNone(verified_manifest)
        self.assertTrue(verified_manifest["services_stopped_before_archive"])

        # 7) unload & down: require --yes on non-TTY, touch ONLY managed container, preserve project files
        no_tty_unload = self._run_deploy(["unload"], input_text="")
        self.assertNotEqual(0, no_tty_unload.returncode)

        ul_res = self._run_deploy(["unload", "--expect-project", "site-e2e", "--yes"])
        self.assertEqual(0, ul_res.returncode, ul_res.stderr)
        self.assertTrue((proj / "01-global.yaml").is_file())

        dn_res = self._run_deploy(["down", "--yes"])
        self.assertEqual(0, dn_res.returncode, dn_res.stderr)
        self.assertIsNone(self._read_mock_state()["container"])
        self.assertTrue((proj / "01-global.yaml").is_file())
        self.assertTrue((proj / "02-devices_config.csv").is_file())

        # Host lock file `deploy.lock` exists with 0600 permissions
        lock_file = self.host_state_dir / "deploy.lock"
        self.assertTrue(lock_file.is_file())
        self.assertEqual(0o600, stat.S_IMODE(lock_file.lstat().st_mode))

        # 8) Unmanaged container named `http-ztp` (without managed=true label) is strictly refused by unload/down!
        self._write_mock_state(
            {
                "container": {
                    "name": "http-ztp",
                    "running": True,
                    "image": "nginx:latest",
                    "image_id": self.image_id,
                    "mounts": [],
                    "labels": {},
                    "envs": {},
                }
            }
        )
        unmanaged_down = self._run_deploy(["down", "--yes"])
        self.assertNotEqual(0, unmanaged_down.returncode)
        self.assertIn("unmanaged", unmanaged_down.stderr.casefold())
        self.assertIsNotNone(self._read_mock_state()["container"])

    def test_entrypoint_runtime_state_lifecycle_and_resume(self) -> None:
        entrypoint_mod = load_script("wt223b_entrypoint_lifecycle", ENTRYPOINT_PATH)
        with tempfile.TemporaryDirectory(prefix="wt223b-lifecycle-") as tmpdir:
            base = Path(tmpdir)
            fake_root = base / "srv/http-ztp"
            (fake_root / "infra/apache").mkdir(parents=True)
            shutil.copy2(ROOT / "infra/apache/boundary.py", fake_root / "infra/apache/boundary.py")
            proj = fake_root / "DAY0-Prepare/site-resume"
            _write_minimal_project(proj, ztp_prefix="/ztp-resume")
            os.symlink("site-resume", fake_root / "DAY0-Prepare/activate-project")

            state_dir = base / "var/lib/http-ztp"
            boundary_conf = base / "etc/apache2/conf-enabled/http-ztp-public-boundary.conf"
            listeners_conf = base / "etc/apache2/conf-enabled/http-ztp-listeners.conf"
            cgi_dir = base / "usr/lib/cgi-bin"

            sup_calls: list[list[str]] = []

            def fake_sup_runner(cmd, **_kwargs):
                argv = [str(x) for x in cmd]
                sup_calls.append(argv)
                if argv == ["supervisorctl", "status"]:
                    return subprocess.CompletedProcess(
                        argv,
                        0,
                        "apache2 RUNNING pid 10, uptime 0:01:00\ndhcpd RUNNING pid 11, uptime 0:01:00\n",
                        "",
                    )
                return subprocess.CompletedProcess(argv, 0, "", "")

            with (
                mock.patch.object(entrypoint_mod, "DEFAULT_BOUNDARY_CONF", boundary_conf),
                mock.patch.object(entrypoint_mod, "DEFAULT_LISTENERS_CONF", listeners_conf),
                mock.patch.object(entrypoint_mod, "DEFAULT_CGI_BIN_DIR", cgi_dir),
            ):
                state_doc = entrypoint_mod.record_active_runtime_state(
                    http_root=fake_root,
                    project_dir=proj,
                    deployment_scope="prod",
                    state_dir=state_dir,
                    runner=fake_sup_runner,
                )
                self.assertTrue(state_doc["active"])
                self.assertEqual(["apache2", "dhcpd"], state_doc["services"])

                sup_calls.clear()
                rc = entrypoint_mod.resume_services(http_root=fake_root, state_dir=state_dir, runner=fake_sup_runner)
                self.assertEqual(0, rc)
                self.assertIn(["supervisorctl", "start", "apache2"], sup_calls)
                self.assertIn(["supervisorctl", "start", "dhcpd"], sup_calls)

                sup_calls.clear()
                entrypoint_mod.stop_control_services(state_dir=state_dir, runner=fake_sup_runner)
                saved = json.loads((state_dir / "active-runtime.json").read_text(encoding="utf-8"))
                self.assertFalse(saved["active"])
                self.assertIn(["supervisorctl", "stop", "apache2"], sup_calls)
                self.assertIn(["supervisorctl", "stop", "ztp-monitor"], sup_calls)


if __name__ == "__main__":
    unittest.main()
