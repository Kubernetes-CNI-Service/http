#!/usr/bin/env python3
"""Direct and cross-script workflow contracts for v3.1.21 lane WT-21-1A.

Covers:
1. .18 K4 Native Apache dynamic <HTTP_ROOT> Alias whitelist (infra/apache/boundary.py,
   infra/infra-setup.py, infra/infra-teardown.sh), I-003 admin read-only / nvis read-write
   separation, /home/<operator> 0750 + www-data:x traversal ACL, infra/docker/* preservation,
   retirement of infra/infra-setup.sh, and direct reading of infra/dependencies.json.
2. W4 paired tools/control-auth.py + tools/control_auth.py digest verification and atomic
   paired installation into /usr/local/lib/http-ztp/ (verified with `python3 -IB ... --help`
   and `authorize`).
3. BUG-09:
   - infra/ubuntu24_host.py: Supermicro/AMI `(Empty User)` / `<Empty>` empty slot recognition,
     and IPMI >16-byte password `ipmitool user test <uid> 20`.
   - infra/infra-setup.py: BlueField `lspci -D` PCI Domain preservation, 1-to-1 record-boundary
     `PCI BDF <-> /dev/mst/mt...` mapping (fail-closed on ambiguity), and `mlxconfig q` reading
     the `Current` column rather than `[-1]` Next-Boot column.
   - infra/check_infra.py & infra/deploy_infra.py: `timeout=120` on all remote `ssh`/`scp`
     invocations and clean `subprocess.TimeoutExpired` handling.
"""

from __future__ import annotations

from contextlib import redirect_stdout
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
INFRA_DIR = ROOT / "infra"
TOOLS_DIR = ROOT / "tools"
BOUNDARY_PY = INFRA_DIR / "apache/boundary.py"
INFRA_SETUP_PY = INFRA_DIR / "infra-setup.py"
INFRA_TEARDOWN_SH = INFRA_DIR / "infra-teardown.sh"
UBUNTU_HOST_PY = INFRA_DIR / "ubuntu24_host.py"
DEPLOY_INFRA_PY = INFRA_DIR / "deploy_infra.py"
CHECK_INFRA_PY = INFRA_DIR / "check_infra.py"
DEPS_PY = INFRA_DIR / "deps.py"
DEPENDENCIES_JSON = INFRA_DIR / "dependencies.json"
CONTROL_AUTH_WRAPPER = TOOLS_DIR / "control-auth.py"
CONTROL_AUTH_CORE = TOOLS_DIR / "control_auth.py"

EXPECTED_WRAPPER_SHA256 = "1716f290e2a2ba8401c9f3ec9c05871ff65334220dad69f89f6dd4087529b2c1"
EXPECTED_CORE_SHA256 = "1500d5585642135bf56d1d5ed30eccf5061eda99eee12561dc0854b020b0e811"


def _load_module(name: str, path: Path, extra_sys_path: Path | None = None):
    added = str(extra_sys_path) if extra_sys_path is not None else None
    if added and added not in sys.path:
        sys.path.insert(0, added)
    try:
        spec = importlib.util.spec_from_file_location(name, path)
        if spec is None or spec.loader is None:
            raise RuntimeError(f"cannot load module {name} from {path}")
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
    finally:
        if added and added in sys.path:
            sys.path.remove(added)


def _independent_apache_evaluate(
    config: str,
    *,
    uri: str,
    method: str = "GET",
    user: str | None = None,
) -> tuple[bool, int]:
    """Independent Apache 2.4 Alias + Directory/Files + LocationMatch evaluator for tests.

    Never imports or calls any verdict function from infra/apache/boundary.py: parses raw
    Apache directives directly from *config* text.
    """
    verb = method.upper()
    clean_uri = uri.split("?", 1)[0]

    # 1. Check all <LocationMatch "..."> blocks in appearance order.
    loc_denied = False
    loc_auth_decision: tuple[bool, int] | None = None
    for match in re.finditer(
        r'^<LocationMatch "([^"]+)">\n(.*?)^</LocationMatch>$',
        config,
        re.MULTILINE | re.DOTALL,
    ):
        pattern = re.compile(match.group(1))
        body = match.group(2)
        if not pattern.search(clean_uri):
            continue
        if re.search(r"^\s*Require all denied\s*$", body, re.MULTILINE):
            loc_denied = True
        if "AuthType Basic" in body:
            loc_auth_decision = _eval_auth_block(body, verb=verb, user=user)

    if loc_denied:
        return False, 403
    if loc_auth_decision is not None and not loc_auth_decision[0]:
        return loc_auth_decision

    # Check RedirectMatch (e.g. /monitor -> /monitor/monitor.html) after LocationMatch auth.
    for match in re.finditer(
        r'^RedirectMatch\s+302\s+"([^"]+)"\s+"([^"]+)"$',
        config,
        re.MULTILINE,
    ):
        if re.search(match.group(1), clean_uri):
            if loc_auth_decision is not None:
                return loc_auth_decision
            return True, 302

    # 2. Resolve ScriptAliasMatch and Alias mappings.
    mapped_path: str | None = None
    is_script = False
    for match in re.finditer(
        r'^ScriptAliasMatch\s+"([^"]+)"\s+"([^"]+)"$',
        config,
        re.MULTILINE,
    ):
        m = re.match(match.group(1), clean_uri)
        if m:
            target = match.group(2)
            for idx, group_val in enumerate(m.groups(), 1):
                if group_val is not None:
                    target = target.replace(f"${idx}", group_val)
            mapped_path = target
            is_script = True
            break

    if mapped_path is None:
        # Longest matching Alias wins, as in Apache mod_alias.
        aliases: list[tuple[str, str]] = re.findall(
            r'^Alias\s+"([^"]+)"\s+"([^"]+)"$', config, re.MULTILINE
        )
        for url_prefix, fs_target in sorted(aliases, key=lambda item: len(item[0]), reverse=True):
            if url_prefix.endswith("/"):
                if clean_uri.startswith(url_prefix):
                    suffix = clean_uri[len(url_prefix):]
                    if ".." in suffix.split("/"):
                        return False, 403
                    mapped_path = fs_target + suffix
                    break
            elif clean_uri == url_prefix:
                mapped_path = fs_target
                break

    if mapped_path is None:
        return False, 403

    # 3. Evaluate <Directory "..."> and <DirectoryMatch "..."> (shortest to longest, then Match).
    allowed = False
    status = 403
    basename = mapped_path.rsplit("/", 1)[-1]
    parent_dir = mapped_path.rsplit("/", 1)[0] or "/"

    dir_blocks: list[tuple[int, str]] = []
    for match in re.finditer(
        r'^<Directory "([^"]+)">\n(.*?)^</Directory>$',
        config,
        re.MULTILINE | re.DOTALL,
    ):
        dir_path = match.group(1).rstrip("/") or "/"
        if parent_dir == dir_path or parent_dir.startswith(dir_path + "/"):
            dir_blocks.append((len(dir_path), match.group(2)))
    dir_blocks.sort(key=lambda item: item[0])

    dir_match_blocks: list[str] = []
    for match in re.finditer(
        r'^<DirectoryMatch "([^"]+)">\n(.*?)^</DirectoryMatch>$',
        config,
        re.MULTILINE | re.DOTALL,
    ):
        if re.search(match.group(1), parent_dir):
            dir_match_blocks.append(match.group(2))

    for body in [b for _, b in dir_blocks] + dir_match_blocks:
        top_only = re.sub(
            r"<Files(?:Match)?\s+[^>]+>.*?</Files(?:Match)?>",
            "",
            body,
            flags=re.DOTALL,
        )
        if re.search(r"^\s*Require all denied\s*$", top_only, re.MULTILINE):
            allowed, status = False, 403
        for fmatch in re.finditer(
            r'<Files "([^"]+)">\n(.*?)</Files>',
            body,
            re.DOTALL,
        ):
            if basename == fmatch.group(1):
                allowed, status = _eval_file_or_auth_block(fmatch.group(2), verb=verb, user=user)
        for fmatch in re.finditer(
            r'<FilesMatch "([^"]+)">\n(.*?)</FilesMatch>',
            body,
            re.DOTALL,
        ):
            if re.search(fmatch.group(1), basename):
                allowed, status = _eval_file_or_auth_block(fmatch.group(2), verb=verb, user=user)

    if is_script and loc_auth_decision is not None:
        if not loc_auth_decision[0]:
            return loc_auth_decision
    return allowed, status


def _eval_auth_block(body: str, *, verb: str, user: str | None) -> tuple[bool, int]:
    if not user:
        return False, 401
    if "<RequireAny>" in body:
        # Control CGI role block: nvis (any method here) OR (admin + GET/HEAD).
        if user == "nvis":
            return True, 200
        if user == "admin":
            if verb in {"GET", "HEAD"}:
                return True, 200
            return False, 403
        return False, 403
    req_users_match = re.search(r"Require user ([A-Za-z0-9_ -]+)", body)
    allowed_users = set(req_users_match.group(1).split()) if req_users_match else set()
    if user not in allowed_users:
        return False, 403
    if "REQUEST_METHOD" in body and verb not in {"GET", "HEAD"}:
        return False, 405
    return True, 200


def _eval_file_or_auth_block(body: str, *, verb: str, user: str | None) -> tuple[bool, int]:
    if "AuthType Basic" in body:
        return _eval_auth_block(body, verb=verb, user=user)
    if "REQUEST_METHOD" in body:
        if verb in {"GET", "HEAD"}:
            return True, 200
        return False, 405
    if "Require all granted" in body:
        return True, 200
    return False, 403


class ApacheAliasBoundaryDirectTests(unittest.TestCase):
    """Direct contracts for .18 K4 Native Apache Alias whitelist and infra-setup.sh retirement."""

    @classmethod
    def setUpClass(cls):
        cls.boundary = _load_module("v3121_apache_boundary", BOUNDARY_PY, INFRA_DIR)
        cls.setup_mod = _load_module("v3121_infra_setup", INFRA_SETUP_PY, INFRA_DIR)

    def test_retired_infra_setup_sh_is_removed_from_repo_and_docker_is_untouched(self):
        self.assertFalse(
            (INFRA_DIR / "infra-setup.sh").exists(),
            "infra/infra-setup.sh must be retired from the repository in .18 K4",
        )
        self.assertFalse(
            (INFRA_DIR / "docker").exists(),
            "legacy infra/docker/* retired in v3.1.22 WT-22-3A",
        )

    def test_dynamic_http_root_renders_exact_alias_whitelist_for_operator_and_srv_layouts(self):
        for http_root in ("/home/opuser/http", "/srv/http-ztp"):
            with self.subTest(http_root=http_root):
                rendered = self.boundary.render_apache_public_boundary(http_root)
                self.assertIn("# HTTP-ZTP-PUBLIC-BOUNDARY-V2", rendered)
                self.assertNotIn("DocumentRoot", rendered)
                self.assertNotIn("Require valid-user", rendered)
                self.assertNotIn("cumulus\n", rendered)
                self.assertNotRegex(rendered, r"Require\s+user\s+[^\n]*\bcumulus\b")
                self.assertIn(f'SetEnv HTTP_ROOT "{http_root}"', rendered)
                self.assertIn("SetEnv CONTROL_REQUIRE_AUTH 1", rendered)
                self.assertGreaterEqual(
                    rendered.count('Header always set Cache-Control "no-store"'), 3
                )

                aliases = dict(
                    re.findall(r'^Alias\s+"([^"]+)"\s+"([^"]+)"$', rendered, re.MULTILINE)
                )
                expected_aliases = {
                    "/ztp/ztp-bootstrap_oob.sh": f"{http_root}/ztp/ztp-bootstrap_oob.sh",
                    "/ztp/ztp-bootstrap_oobofoob.sh": f"{http_root}/ztp/ztp-bootstrap_oobofoob.sh",
                    "/ztp/ztp.json": f"{http_root}/ztp/ztp.json",
                    "/ztp/config/nvos/disable-password-hardening.nv": (
                        f"{http_root}/ztp/config/nvos/disable-password-hardening.nv"
                    ),
                    "/ztp/config/publickey/": f"{http_root}/ztp/config/publickey/",
                    "/ztp/config/cumulus/latest_yaml/": f"{http_root}/ztp/config/cumulus/latest_yaml/",
                    "/ztp/config/nvos/latest_yaml/": f"{http_root}/ztp/config/nvos/latest_yaml/",
                    "/ztp/image/cumulus/": f"{http_root}/ztp/image/cumulus/",
                    "/ztp/image/nvos/": f"{http_root}/ztp/image/nvos/",
                    "/ztp/image/": f"{http_root}/image/",
                    "/ztp/firmware/": f"{http_root}/firmware/",
                    "/image/": f"{http_root}/image/",
                    "/firmware/": f"{http_root}/firmware/",
                    "/apps/": f"{http_root}/apps/",
                    "/monitor/monitor.html": f"{http_root}/monitor/monitor.html",
                    "/monitor/99-output-p2p/": f"{http_root}/monitor/99-output-p2p/",
                }
                self.assertEqual(expected_aliases, aliases)

    def test_url_and_role_matrix_allows_exact_ztp_and_blocks_n15_n43_sources_and_admin_writes(self):
        config = self.boundary.render_apache_public_boundary("/home/opuser/http")

        # Unauthenticated ZTP & local APT GET/HEAD must be reachable (exact wire URLs unchanged).
        public_urls = (
            "/ztp/ztp-bootstrap_oob.sh",
            "/ztp/ztp-bootstrap_oobofoob.sh",
            "/ztp/ztp.json",
            "/ztp/config/nvos/disable-password-hardening.nv",
            "/ztp/config/publickey/mgmt-server.pub",
            "/ztp/config/publickey/laptop.pub",
            "/ztp/config/cumulus/latest_yaml/0200000000cc.yaml",
            "/ztp/config/cumulus/latest_yaml/0200000000cc.mode",
            "/ztp/config/cumulus/latest_yaml/0200000000cc.spx",
            "/ztp/config/cumulus/latest_yaml/default_5.16.5.yaml",
            "/ztp/config/nvos/latest_yaml/0200000000cc.yaml",
            "/ztp/config/nvos/latest_yaml/default_ib.yaml",
            "/ztp/image/cumulus/cumulus-linux-5.16.4-mlx-amd64.bin",
            "/ztp/image/nvos/nvos-25.02.7002-amd64.bin",
            "/apps/ubuntu-24.04/amd64/Packages.gz",
            "/apps/ubuntu-24.04/amd64/Packages",
            "/apps/ubuntu-24.04/amd64/lldpd_1.0.18-1_amd64.deb",
        )
        for uri in public_urls:
            for verb in ("GET", "HEAD"):
                with self.subTest(uri=uri, verb=verb):
                    ok, code = _independent_apache_evaluate(config, uri=uri, method=verb)
                    self.assertTrue(ok, f"expected public ZTP/APT URL {verb} {uri} allowed, got {code}")
                    self.assertEqual(200, code)
            with self.subTest(uri=uri, verb="POST"):
                ok, _code = _independent_apache_evaluate(config, uri=uri, method="POST")
                self.assertFalse(ok, f"static ZTP/APT URL must reject POST: {uri}")

        # Sensitive paths, source code, CSVs, rotated logs (N43), N15 state, *-status, 99-output-bringup
        # must ALL be denied even to authenticated nvis/admin users!
        denied_urls = (
            "/",
            "/README.md",
            "/user-manual.html",
            "/DAY0-Prepare/11-load.py",
            "/DAY0-Prepare/site-a/01-global.yaml",
            "/DAY0-Prepare/site-a/02-devices_config.csv",
            "/DAY0-Prepare/site-a/02-dhcp-subnet_config.csv",
            "/infra/infra-setup.py",
            "/infra/ubuntu24_host.py",
            "/infra/infra-status",
            "/infra/collected/20261218T000000Z/summary.json",
            "/infra/logs/infra-setup-20261218_000000-1.log",
            "/infra/logs/infra-setup-20261218_000000-1.log.1.gz",
            "/monitor/generate-monitor-html.py",
            "/monitor/generate-monitor.log",
            "/monitor/generate-monitor.log.1.gz",
            "/monitor/manual-ztp-control.cgi",
            "/monitor/02-devices_config.csv",
            "/monitor/status/switch-collection.status.json",
            "/monitor/ztp-status/latest/report.json",
            "/monitor/99-output-monitor/state.json",
            "/monitor/99-output-monitor/ethernet/eth-status/eth-switch-status.json",
            "/monitor/ethernet/eth-info/20261218-0000-prod.tar.gz",
            "/monitor/99-output-p2p/p2p-air.json",
            "/monitor/99-output-p2p/site-lldpq.dot",
            "/ethernet/monitor/eth-status/eth-switch-status.json",
            "/ethernet/monitor/cronjob.log.2.gz",
            "/infiniband/monitor/ib-status/ib-switch-status.json",
            "/infiniband/monitor/ufm-status/ufm-status.json",
            "/nvlink/monitor/nvsw-status/nvsw-switch-status.json",
            "/infiniband/bringup/99-output-bringup/device-state.json",
            "/ztp/manual-ztp.py",
            "/ztp/.setup_manifest",
            "/.ztp-prefix-publication.json",
            "/.deployment.lock",
            "/ztp/status/latest/devices.csv",
            "/ztp/backup/yaml-backup/leaf01.yaml",
            "/ztp/optimize/prod-sample/generated-latest/leaf01.yaml",
            "/ztp/config/isc-dhcp-server/dhcpd.conf",
            "/ztp/config/isc-dhcp-server/dhcpd_eth.hosts",
            "/ztp/config/cumulus/template/90-c2-generate_configs.py",
            "/ztp/config/nvos/template/02-devices_config.csv",
            "/ztp/config/publickey/not-a-pubkey.txt",
            "/apps/ubuntu-24.04/amd64/partial/staged.deb",
            "/tools/control_auth.py",
            "/tools/control-auth.py",
        )
        for uri in denied_urls:
            for user in (None, "admin", "nvis", "cumulus"):
                with self.subTest(uri=uri, user=user):
                    ok, code = _independent_apache_evaluate(
                        config, uri=uri, method="GET", user=user
                    )
                    self.assertFalse(ok, f"private path {uri} leaked for user={user!r}")
                    self.assertEqual(403, code)

        # Monitor static pages: anonymous -> 401, cumulus -> 403, admin/nvis GET/HEAD -> 200, POST -> denied.
        monitor_static = (
            "/monitor/monitor.html",
            "/monitor/99-output-p2p/fabric-lldpq.html",
            "/monitor/99-output-p2p/fabric-air.html",
            "/monitor/99-output-p2p/20261218-ethernet-topology-validation.xlsx",
        )
        for uri in monitor_static:
            self.assertEqual(
                (False, 401), _independent_apache_evaluate(config, uri=uri, method="GET", user=None)
            )
            self.assertEqual(
                (False, 403),
                _independent_apache_evaluate(config, uri=uri, method="GET", user="cumulus"),
            )
            for user in ("admin", "nvis"):
                self.assertEqual(
                    (True, 200),
                    _independent_apache_evaluate(config, uri=uri, method="GET", user=user),
                )
                ok_post, _ = _independent_apache_evaluate(config, uri=uri, method="POST", user=user)
                self.assertFalse(ok_post)

        # Control CGI endpoints: admin GET/HEAD allowed (200), admin POST denied (403);
        # nvis GET/HEAD/POST allowed (200); cumulus denied (403); anonymous (401).
        cgi_uris = (
            "/monitor/control/ztp-monitor",
            "/monitor/control/switch-collection",
            "/monitor/control/manual-ztp",
            "/cgi-bin/ztp-monitor-control",
            "/cgi-bin/switch-collection-control",
            "/cgi-bin/manual-ztp-control",
        )
        for uri in cgi_uris:
            self.assertEqual(
                (False, 401), _independent_apache_evaluate(config, uri=uri, method="GET", user=None)
            )
            self.assertEqual(
                (False, 403),
                _independent_apache_evaluate(config, uri=uri, method="GET", user="cumulus"),
            )
            self.assertEqual(
                (True, 200),
                _independent_apache_evaluate(config, uri=uri, method="GET", user="admin"),
            )
            self.assertEqual(
                (False, 403),
                _independent_apache_evaluate(config, uri=uri, method="POST", user="admin"),
            )
            self.assertEqual(
                (True, 200),
                _independent_apache_evaluate(config, uri=uri, method="GET", user="nvis"),
            )
            self.assertEqual(
                (True, 200),
                _independent_apache_evaluate(config, uri=uri, method="POST", user="nvis"),
            )

    def test_custom_ztp_url_prefix_and_invalid_root_or_prefix_rejection(self):
        custom_cfg = self.boundary.render_apache_public_boundary(
            "/home/opuser/http", ztp_url_prefix="/custom/ztp-pub"
        )
        self.assertEqual(
            (True, 200),
            _independent_apache_evaluate(
                custom_cfg,
                uri="/custom/ztp-pub/config/cumulus/latest_yaml/0200000000cc.yaml",
                method="GET",
            ),
        )
        for bad_root in ("relative/http", "/", "/root", "/root/http", "/home/bad\"quote/http"):
            with self.subTest(bad_root=bad_root), self.assertRaises(ValueError):
                self.boundary.render_apache_public_boundary(bad_root)

        for bad_prefix in (
            "/DAY0-Prepare",
            "/status",
            "/nested/backup",
            "/99-output-bringup",
            "/99-output-monitor",
            "/eth-status",
            "/monitor/ztp-status",
            "/config/isc-dhcp-server",
        ):
            with self.subTest(bad_prefix=bad_prefix), self.assertRaises(ValueError):
                self.boundary.render_apache_public_boundary(
                    "/home/opuser/http", ztp_url_prefix=bad_prefix
                )

    def test_boundary_cli_help_and_sha256_output(self):
        help_res = subprocess.run(
            [sys.executable, "-B", str(BOUNDARY_PY), "--help"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(0, help_res.returncode, help_res.stderr)
        self.assertIn("usage:", help_res.stdout.casefold())

        rendered = self.boundary.render_apache_public_boundary("/srv/http-ztp")
        expected_sha = hashlib.sha256(rendered.encode("utf-8")).hexdigest()
        sha_res = subprocess.run(
            [sys.executable, "-B", str(BOUNDARY_PY), "--http-root", "/srv/http-ztp", "--sha256"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(0, sha_res.returncode, sha_res.stderr)
        self.assertEqual(expected_sha, sha_res.stdout.strip())


class DependenciesJsonDirectTests(unittest.TestCase):
    """Direct and deps.py consistency contracts for reading infra/dependencies.json directly."""

    @classmethod
    def setUpClass(cls):
        cls.setup_mod = _load_module("v3121_infra_setup_deps", INFRA_SETUP_PY, INFRA_DIR)

    def test_infra_setup_reads_dependencies_json_directly_and_fails_closed_on_corruption(self):
        raw_table = json.loads(DEPENDENCIES_JSON.read_text(encoding="ascii"))
        loaded = self.setup_mod.load_apt_sets_from_dependencies(DEPENDENCIES_JSON)
        self.assertEqual(tuple(raw_table["apt_sets"]["base"]["packages"]), loaded["base"])
        self.assertEqual(tuple(raw_table["apt_sets"]["common"]["packages"]), loaded["common"])
        self.assertEqual(tuple(raw_table["apt_sets"]["ztp"]["packages"]), loaded["ztp"])
        self.assertEqual(
            tuple(raw_table["apt_sets"]["optional-services"]["packages"]),
            loaded["optional_services"],
        )

        with tempfile.TemporaryDirectory(prefix="wt21-deps-direct-") as tmp:
            tree = Path(tmp) / "http"
            infra = tree / "infra"
            infra.mkdir(parents=True)
            for src in (INFRA_SETUP_PY, UBUNTU_HOST_PY, INFRA_DIR / "infra-neutral.conf"):
                shutil.copy2(src, infra / src.name)
            mutated = json.loads(DEPENDENCIES_JSON.read_text(encoding="ascii"))
            mutated["apt_sets"]["common"]["packages"].append("acl")
            (infra / "dependencies.json").write_text(
                json.dumps(mutated, indent=2, sort_keys=True) + "\n", encoding="ascii"
            )

            isolated_mod = _load_module(
                "v3121_infra_setup_mutated_deps", infra / "infra-setup.py", infra
            )
            self.assertIn("acl", isolated_mod.COMMON_PACKAGES)
            self.assertIn("acl", isolated_mod.MGMT_CACHE_PACKAGES)
            instance = isolated_mod.InfraSetup(isolated_mod.parse_arguments(["--client"]))
            self.assertIn("acl", instance.common_packages)
            self.assertIn("acl", instance.mgmt_cache_packages)

            # Corrupt dependencies.json -> must fail closed rather than silently falling back.
            (infra / "dependencies.json").write_text("{not-valid-json\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                self.setup_mod.load_apt_sets_from_dependencies(infra / "dependencies.json")

    def test_deps_py_files_target_stays_green(self):
        res = subprocess.run(
            [sys.executable, "-B", str(DEPS_PY), "check", "--target", "files", "--json"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(0, res.returncode, res.stdout + res.stderr)
        payload = json.loads(res.stdout)
        self.assertTrue(payload["ok"], payload)


FAKE_MGMT_TOOL = r'''#!{python}
import json, os, re, subprocess, sys

STATE = os.environ["WT21_FAKE_STATE"]
HOST_ROOT = os.environ["WT21_FAKE_ROOT"]
REWRITE = re.compile(r"(?<![\w/.-])(/etc/|/usr/share/zoneinfo|/run/|/var/lib/http-infra)")


def load():
    with open(STATE, encoding="utf-8") as fh:
        return json.load(fh)


def save(state):
    tmp = f"{STATE}.tmp.{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(state, fh)
    os.replace(tmp, STATE)


def host(path):
    return os.path.join(HOST_ROOT, path.lstrip("/"))


def record(entry):
    with open(STATE + ".calls", "a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry) + "\n")


DOCKER_NAMES = ("docker.io", "docker-ce", "docker-ce-cli", "containerd.io")


def main():
    tool = os.path.basename(sys.argv[0])
    args = sys.argv[1:]
    state = load()
    record({"tool": tool, "args": args if tool != "bash" else [args[0], args[-1][:80]]})

    if tool == "uname" and args == ["-m"]:
        print("x86_64")
        return 0
    if tool == "hostname":
        print("mgmt01.lab.example" if args in ([], ["-f"]) else "")
        return 0
    if tool == "getent":
        return 0
    if tool == "systemctl":
        if args[:1] == ["show"] and "--property=LoadState" in args:
            print("loaded")
            return 0
        if args[:1] == ["show"] and "--property=ActiveState" in args:
            print(state.get("apache_active", "inactive"))
            return 0
        if args[:1] == ["is-enabled"]:
            print("disabled")
            return 1
        if args[:1] == ["is-active"]:
            if "--quiet" in args:
                return 0 if state.get("apache_active") == "active" and args[-1] == "apache2" else 3
            print("active")
            return 0
        if args == ["stop", "apache2"]:
            state["apache_active"] = "inactive"
            save(state)
            return 0
        if args == ["start", "apache2"]:
            state["apache_active"] = "active"
            save(state)
            return 0
        return 0
    if tool == "timedatectl":
        if args == ["show", "-p", "Timezone", "--value"]:
            print(state.get("timezone", "Asia/Taipei"))
            return 0
        if args == ["show", "-p", "NTPSynchronized", "--value"]:
            print("yes")
            return 0
        if args == ["status"]:
            print("Time zone: Asia/Taipei")
            return 0
        return 0
    if tool == "dpkg" and args[:1] == ["-s"]:
        return 0 if args[1] in state.get("installed", {}) else 1
    if tool == "dpkg-query":
        if any(item.startswith("-f=${binary:Package}") for item in args):
            for name in sorted(DOCKER_NAMES):
                if name in state.get("installed", {}):
                    sys.stdout.write(f"{name}\tamd64\tinstall ok installed\n")
                else:
                    sys.stdout.write(f"{name}\t\tunknown ok not-installed\n")
            return 0
        pkg = args[2]
        if pkg not in state.get("installed", {}):
            return 1
        sys.stdout.write(state["installed"][pkg] if args[1] == "-f=${Version}" else "installed")
        return 0
    if tool == "dpkg-deb" and args[:1] == ["-f"]:
        print("Package: lldpd\nVersion: 1.0\nArchitecture: amd64")
        return 0
    if tool == "apt-get":
        if "install" in args and "--download-only" not in args:
            pkgs = args[args.index("-y") + 1:]
            for pkg in pkgs:
                if not pkg.endswith(".deb"):
                    state.setdefault("installed", {})[pkg] = f"{pkg}-1.0"
            save(state)
        print("Fetched 1 kB in 0s (1 kB/s)")
        return 0
    if tool in ("a2enconf", "a2enmod"):
        kind, suffix = ("conf", ".conf") if tool == "a2enconf" else ("mods", ".load")
        enabled = host(f"/etc/apache2/{kind}-enabled/{args[0]}{suffix}")
        os.makedirs(os.path.dirname(enabled), exist_ok=True)
        if not os.path.lexists(enabled):
            os.symlink(f"../{kind}-available/{args[0]}{suffix}", enabled)
        return 0
    if tool == "a2dissite":
        target = host(f"/etc/apache2/sites-enabled/{args[0]}.conf")
        if os.path.lexists(target):
            os.unlink(target)
        return 0
    if tool == "apache2ctl" and args == ["configtest"]:
        return state.get("configtest_rc", 0)
    if tool == "getfacl":
        target = args[-1]
        for entry in state.get("acls", {}).get(target, []):
            print(entry)
        return 0
    if tool == "setfacl":
        # setfacl -m u:www-data:x <dir>
        spec, target = args[-2], args[-1]
        if spec == "u:www-data:x":
            state.setdefault("acls", {})[target] = ["user::rwx", "user:www-data:--x", "group::r-x", "other::---"]
            save(state)
            return 0
        return 2
    if tool == "lspci":
        sys.stdout.write(state.get("lspci", ""))
        return 0
    if tool == "mst":
        if args[:1] == ["status"]:
            sys.stdout.write(state.get("mst_status", ""))
        return 0
    if tool == "mlxconfig":
        dev = args[args.index("-d") + 1] if "-d" in args else ""
        if args[-1:] == ["q"]:
            per_dev = state.get("mlxconfig_by_dev", {})
            sys.stdout.write(per_dev.get(dev, state.get("mlxconfig_q", "")))
        return 0
    if tool == "ipmitool":
        return 0
    if tool == "wget":
        return 8
    if tool == "curl":
        return 7
    if tool == "python3":
        # Execute the REAL installed control-auth.py for --help / status / validate / ensure / decisions
        # when testing paired installation, with Monitor authority mocked only for root-only /var/lib state.
        helper_path = args[0]
        subcmd = args[1] if len(args) > 1 else ""
        # Verify sibling control_auth.py actually imports cleanly in isolated mode (-I -B)!
        probe = subprocess.run(
            ["{python}", "-I", "-B", helper_path, "--help"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=15,
        )
        if probe.returncode != 0:
            sys.stderr.write(probe.stderr)
            return probe.returncode
        if subcmd.endswith("-decision"):
            sys.stdout.write(state.get("decision_token", "attest-valid"))
            return 0
        if subcmd == "status":
            sys.stdout.write('{"factory_records_active":true,"valid":true}\n')
            return 0
        if subcmd in ("ensure", "validate", "migrate"):
            return 0
        return 99
    if tool == "bash" and len(args) == 2 and args[0] == "-c":
        os.execv("/bin/bash", ["/bin/bash", "-c", REWRITE.sub(lambda m: HOST_ROOT + m.group(1), args[1])])
    return 97


if __name__ == "__main__":
    sys.exit(main())
'''


SANDBOX_LAUNCHER = r'''
import grp, importlib.util, json, os, pwd, sys
from pathlib import Path

cfg = json.loads(os.environ["WT21_LAUNCH_CFG"])
script = cfg["script"]
sys.path.insert(0, os.path.dirname(script))
spec = importlib.util.spec_from_file_location("wt21_infra_setup_live", script)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

mod.HOST_ROOT = Path(cfg["host_root"])
mod.is_root = lambda: True

real_pwnam = pwd.getpwnam
def fake_pwnam(name):
    if name in ("root", "www-data", "_apt", "opuser"):
        uid_map = {"root": 0, "www-data": 33, "_apt": 100, "opuser": os.getuid()}
        return pwd.struct_passwd((name, "x", uid_map[name], uid_map[name], name, f"/home/{name}", "/bin/sh"))
    return real_pwnam(name)

mod.user_exists = lambda name: name in ("root", "www-data", "_apt", "opuser")
mod.chown = lambda path, user, group: None
sys.exit(mod.main(sys.argv[1:]))
'''


class _MgmtSandbox:
    def __init__(self, base: Path, *, under_home: bool = True):
        base = base.resolve()
        self.base = base
        self.root = base / "host"
        if under_home:
            self.home_dir = self.root / "home/opuser"
            self.http = self.home_dir / "http"
        else:
            self.home_dir = None
            self.http = self.root / "srv/http-ztp"
        self.infra = self.http / "infra"
        (self.infra / "apache").mkdir(parents=True)
        for src in (INFRA_SETUP_PY, UBUNTU_HOST_PY, INFRA_DIR / "infra-neutral.conf", DEPENDENCIES_JSON):
            shutil.copy2(src, self.infra / src.name)
        shutil.copy2(BOUNDARY_PY, self.infra / "apache/boundary.py")

        tools = self.http / "tools"
        tools.mkdir(parents=True)
        shutil.copy2(CONTROL_AUTH_WRAPPER, tools / "control-auth.py")
        shutil.copy2(CONTROL_AUTH_CORE, tools / "control_auth.py")
        (self.http / "apps").mkdir(parents=True)
        (self.infra / "01-global.yaml").write_text(
            "common:\n"
            "  switch:\n"
            "    system:\n"
            "      dns:\n"
            "        server:\n"
            "          - 192.0.2.53\n"
            "      ntp:\n"
            "        server:\n"
            "          - 192.0.2.123\n"
            "      date-time:\n"
            "        timezone: Asia/Taipei\n",
            encoding="utf-8",
        )
        if self.home_dir is not None:
            os.chmod(self.home_dir, 0o755)  # Intentionally too open: setup must tighten to 0750 + ACL!

        for rel, content in (
            ("etc/os-release", 'ID=ubuntu\nVERSION_ID="24.04"\nPRETTY_NAME="Ubuntu 24.04 LTS"\n'),
            ("etc/hosts", "127.0.0.1\tlocalhost\n127.0.1.1\tmgmt01.lab.example mgmt01\n"),
            ("etc/systemd/resolved.conf", "[Resolve]\nDNS=192.0.2.53\n"),
            ("etc/systemd/timesyncd.conf", "[Time]\nNTP=192.0.2.123\n"),
            ("etc/lldpd.d/lldpcli.conf", (
                "configure system hostname .\n"
                "configure lldp portidsubtype ifname\n"
                "configure system interface pattern eth*,eno*,enp*,ens*,enP*\n"
            )),
            ("usr/share/zoneinfo/Asia/Taipei", "TZif2\n"),
            ("etc/apache2/ports.conf", "Listen 80\n"),
            ("etc/apache2/sites-available/000-default.conf", "<VirtualHost *:80>\n</VirtualHost>\n"),
        ):
            p = self.root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content, encoding="utf-8")
        for d in (
            "run/lock", "run/systemd/system", "tmp", "usr/sbin", "var/lib",
            "usr/local/lib", "etc/apache2/conf-available", "etc/apache2/conf-enabled",
            "etc/apache2/sites-enabled",
        ):
            (self.root / d).mkdir(parents=True, exist_ok=True)
        (self.root / "etc/apache2/sites-enabled/000-default.conf").symlink_to(
            "../sites-available/000-default.conf"
        )

        self.bin = base / "bin"
        self.bin.mkdir()
        tool_script = self.bin / "_tool.py"
        tool_script.write_text(FAKE_MGMT_TOOL.replace("{python}", sys.executable), encoding="utf-8")
        tool_script.chmod(0o755)
        for name in (
            "uname", "hostname", "getent", "systemctl", "timedatectl", "dpkg", "dpkg-query",
            "dpkg-deb", "apt-get", "a2enconf", "a2enmod", "a2dissite", "apache2ctl",
            "getfacl", "setfacl", "lspci", "mst", "mlxconfig", "ipmitool", "wget", "curl",
            "python3", "bash",
        ):
            (self.bin / name).symlink_to("_tool.py")

        self.state_file = base / "state.json"
        base_installed = {
            "wget": "1.0", "lldpd": "1.0", "tzdata": "1.0",
            "ipmitool": "1.0", "sshpass": "1.0", "docker.io": "1.0", "unzip": "1.0",
            "nfs-common": "1.0", "arping": "1.0", "jq": "1.0",
            "python3": "3.12", "python3-yaml": "6.0", "python3-jinja2": "3.1",
            "python3-openpyxl": "3.1", "python3-pandas": "2.2", "python3-xlsxwriter": "3.2",
            "openssh-client": "9.6", "curl": "8.5", "whois": "5.5",
        }
        self.state = {
            "installed": base_installed,
            "timezone": "Asia/Taipei",
            "apache_active": "inactive",
            "acls": {},
            "lspci": "0000:00:1f.6 Ethernet controller: Intel Corporation I219-LM\n",
            "mst_status": "",
            "mlxconfig_q": "",
            "mlxconfig_by_dev": {},
        }
        self.launcher = base / "launcher.py"
        self.launcher.write_text(SANDBOX_LAUNCHER, encoding="utf-8")

    def run(self, *argv: str) -> tuple[subprocess.CompletedProcess[str], list[dict]]:
        self.state_file.write_text(json.dumps(self.state), encoding="utf-8")
        calls_file = Path(str(self.state_file) + ".calls")
        calls_file.unlink(missing_ok=True)
        env = {
            **os.environ,
            "PATH": f"{self.bin}{os.pathsep}/usr/bin:/bin:/usr/sbin:/sbin",
            "LC_ALL": "C",
            "PYTHONDONTWRITEBYTECODE": "1",
            "TMPDIR": str(self.root / "tmp"),
            "WT21_FAKE_STATE": str(self.state_file),
            "WT21_FAKE_ROOT": str(self.root),
            "WT21_LAUNCH_CFG": json.dumps({
                "script": str(self.infra / "infra-setup.py"),
                "host_root": str(self.root),
            }),
        }
        res = subprocess.run(
            [sys.executable, "-B", str(self.launcher), *argv],
            cwd=self.http,
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=120,
        )
        self.state = json.loads(self.state_file.read_text(encoding="utf-8"))
        calls = (
            [json.loads(line) for line in calls_file.read_text(encoding="utf-8").splitlines()]
            if calls_file.exists()
            else []
        )
        return res, calls


class PairedControlAuthAndHomeAclWorkflowTests(unittest.TestCase):
    """Cross-script workflow: infra-setup.py + apache/boundary.py + control-auth.py/control_auth.py + infra-teardown.sh."""

    def test_source_digests_match_mk21a1_manifest_pins(self):
        self.assertEqual(
            EXPECTED_WRAPPER_SHA256,
            hashlib.sha256(CONTROL_AUTH_WRAPPER.read_bytes()).hexdigest(),
        )
        self.assertEqual(
            EXPECTED_CORE_SHA256,
            hashlib.sha256(CONTROL_AUTH_CORE.read_bytes()).hexdigest(),
        )

    def test_mgmt_installs_paired_control_auth_sets_home_0750_acl_and_renders_dynamic_boundary(self):
        boundary_mod = _load_module("v3121_wf_boundary", BOUNDARY_PY, INFRA_DIR)
        with tempfile.TemporaryDirectory(prefix="wt21-mgmt-wf-") as tmp:
            box = _MgmtSandbox(Path(tmp), under_home=True)
            res, calls = box.run(
                "--mgmt", "--defer-services", "--install-apache", "--skip-doca", "--apply", "--yes"
            )
            self.assertEqual(0, res.returncode, res.stderr + res.stdout)

            # 1. Operator home /home/opuser tightened to 0750 + setfacl -m u:www-data:x.
            assert box.home_dir is not None
            self.assertEqual(0o750, stat.S_IMODE(box.home_dir.stat().st_mode))
            setfacl_calls = [c["args"] for c in calls if c["tool"] == "setfacl"]
            self.assertIn(["-m", "u:www-data:x", str(box.home_dir)], setfacl_calls)

            # 2. Both control-auth.py (0755) and control_auth.py (0644) installed as a paired unit.
            installed_wrapper = box.root / "usr/local/lib/http-ztp/control-auth.py"
            installed_core = box.root / "usr/local/lib/http-ztp/control_auth.py"
            self.assertTrue(installed_wrapper.is_file() and not installed_wrapper.is_symlink())
            self.assertTrue(installed_core.is_file() and not installed_core.is_symlink())
            self.assertEqual(0o755, stat.S_IMODE(installed_wrapper.stat().st_mode))
            self.assertEqual(0o644, stat.S_IMODE(installed_core.stat().st_mode))
            self.assertEqual(
                EXPECTED_WRAPPER_SHA256,
                hashlib.sha256(installed_wrapper.read_bytes()).hexdigest(),
            )
            self.assertEqual(
                EXPECTED_CORE_SHA256,
                hashlib.sha256(installed_core.read_bytes()).hexdigest(),
            )

            # 3. Real `python3 -IB <installed_wrapper> --help` and `authorize` succeed in isolated layout!
            isolated_env = {
                "PATH": "/usr/bin:/bin",
                "LANG": "C",
                "LC_ALL": "C",
                "PYTHONDONTWRITEBYTECODE": "1",
            }
            help_run = subprocess.run(
                [sys.executable, "-I", "-B", str(installed_wrapper), "--help"],
                cwd=tmp,
                env=isolated_env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(0, help_run.returncode, help_run.stderr)
            self.assertIn("usage:", help_run.stdout.casefold())

            admin_post = subprocess.run(
                [
                    sys.executable, "-I", "-B", str(installed_wrapper),
                    "authorize", "--user", "admin", "--method", "POST",
                    "--uri", "/monitor/control/ztp-monitor",
                ],
                cwd=tmp,
                env=isolated_env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(1, admin_post.returncode)
            self.assertEqual(403, json.loads(admin_post.stdout)["http_status"])

            nvis_post = subprocess.run(
                [
                    sys.executable, "-I", "-B", str(installed_wrapper),
                    "authorize", "--user", "nvis", "--method", "POST",
                    "--uri", "/monitor/control/ztp-monitor",
                ],
                cwd=tmp,
                env=isolated_env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(0, nvis_post.returncode, nvis_post.stderr)
            self.assertEqual(200, json.loads(nvis_post.stdout)["http_status"])

            # 4. Dynamic Apache boundary written for canonical /home/opuser/http.
            written_boundary = (
                box.root / "etc/apache2/conf-enabled/http-ztp-public-boundary.conf"
            ).read_text(encoding="utf-8")
            expected_boundary = boundary_mod.render_apache_public_boundary("/home/opuser/http")
            self.assertEqual(expected_boundary, written_boundary)

            # 5. Idempotent check-only rerun sees 0 pending changes (after seeding offline cache Packages.gz).
            apps_arch = box.http / "apps/ubuntu-24.04/amd64"
            stanzas = []
            for pkg in sorted(set(box.state["installed"]) | {"isc-dhcp-server"}):
                deb_name = f"{pkg}_1.0_amd64.deb"
                (apps_arch / deb_name).write_bytes(b"deb")
                stanzas.append(f"Package: {pkg}\nFilename: ./{deb_name}\n")
            import gzip

            (apps_arch / "Packages.gz").write_bytes(
                gzip.compress("\n".join(stanzas).encode("utf-8"))
            )
            check_res, check_calls = box.run("--mgmt", "--defer-services", "--install-apache", "--skip-doca")
            self.assertEqual(0, check_res.returncode, check_res.stderr + check_res.stdout)
            self.assertEqual([], [c for c in check_calls if c["tool"] == "setfacl"])

            # 6. Tampering installed control_auth.py core triggers pending reinstall (exit 3) in check mode
            #    and fails closed in --recover-monitor-authority!
            installed_core.write_bytes(installed_core.read_bytes() + b"\n# drift\n")
            drift_check, _ = box.run("--mgmt", "--defer-services", "--install-apache", "--skip-doca")
            self.assertEqual(3, drift_check.returncode)
            self.assertIn("control_auth.py", drift_check.stdout)

            rec_check, _ = box.run("--recover-monitor-authority")
            self.assertEqual(1, rec_check.returncode)
            self.assertIn("ERROR:", rec_check.stderr)

            # 7. Tampering source tools/control_auth.py core fails closed at the --mgmt source gate!
            (box.http / "tools/control_auth.py").write_bytes(b"# tampered core\n")
            src_tamper, _ = box.run("--mgmt", "--skip-doca")
            self.assertEqual(1, src_tamper.returncode)
            self.assertIn("Control auth core source hash mismatch", src_tamper.stderr)

    def test_teardown_validates_dynamic_boundary_and_paired_control_auth(self):
        subprocess.run(
            ["bash", "-n", str(INFRA_TEARDOWN_SH)],
            check=True,
            capture_output=True,
            text=True,
            timeout=15,
        )
        teardown_text = INFRA_TEARDOWN_SH.read_text(encoding="utf-8")
        self.assertIn(f'control_auth_helper_sha256="{EXPECTED_WRAPPER_SHA256}"', teardown_text)
        self.assertIn(f'control_auth_core_sha256="{EXPECTED_CORE_SHA256}"', teardown_text)
        self.assertIn('control_auth_core="/usr/local/lib/http-ztp/control_auth.py"', teardown_text)

        # Extract preserve_apache_control_boundary and verify it enforces both helper + core digests
        # and dynamic Apache boundary digest!
        start = teardown_text.index("preserve_apache_control_boundary() {")
        end = teardown_text.index("\nrestore_preserved_apache_boundary() {", start)
        preserve_fn = teardown_text[start:end]

        boundary_mod = _load_module("v3121_td_boundary", BOUNDARY_PY, INFRA_DIR)
        with tempfile.TemporaryDirectory(prefix="wt21-teardown-wf-") as tmp:
            tdir = Path(tmp)
            bconf = tdir / "http-ztp-public-boundary.conf"
            rendered = boundary_mod.render_apache_public_boundary("/home/opuser/http")
            bconf.write_text(rendered, encoding="utf-8")
            bsha = hashlib.sha256(bconf.read_bytes()).hexdigest()

            helper = tdir / "control-auth.py"
            core = tdir / "control_auth.py"
            shutil.copy2(CONTROL_AUTH_WRAPPER, helper)
            shutil.copy2(CONTROL_AUTH_CORE, core)
            helper.chmod(0o755)
            core.chmod(0o644)

            events = tdir / "events.log"
            script_tpl = (
                "set -euo pipefail\n"
                f"apache_public_boundary_conf={shlex.quote(str(bconf))}\n"
                f"apache_public_boundary_sha256={shlex.quote(bsha)}\n"
                f"control_auth_helper={shlex.quote(str(helper))}\n"
                f"control_auth_helper_sha256={shlex.quote(EXPECTED_WRAPPER_SHA256)}\n"
                f"control_auth_core={shlex.quote(str(core))}\n"
                f"control_auth_core_sha256={shlex.quote(EXPECTED_CORE_SHA256)}\n"
                "control_auth_file=/etc/http-ztp/control-users.htpasswd\n"
                "apache_boundary_snapshot=held\n"
                "protected_monitor_content_present() { return 0; }\n"
                f"stop_apache_for_auth_failure() {{ echo 'stopped' >> {shlex.quote(str(events))}; }}\n"
                f"error() {{ echo \"ERR:$*\" >> {shlex.quote(str(events))}; }}\n"
                f"success() {{ echo \"OK:$*\" >> {shlex.quote(str(events))}; }}\n"
                "stat() { printf '1\\n'; }\n"
                "sha256sum() { /usr/bin/shasum -a 256 \"$1\"; }\n"
                "capture_monitor_authority_decision() { monitor_authority_decision='attest-valid'; return 0; }\n"
                + preserve_fn.replace(
                    'if ! "$control_auth_helper" validate; then',
                    f'if ! "{sys.executable}" -I -B "$control_auth_helper" --help >/dev/null; then',
                )
                + "\npreserve_apache_control_boundary\n"
            )
            ok_run = subprocess.run(
                ["/bin/bash", "-c", script_tpl],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(0, ok_run.returncode, ok_run.stderr + events.read_text(encoding="utf-8") if events.exists() else ok_run.stderr)
            self.assertIn("OK:Preserving authenticated Apache boundary V2", events.read_text(encoding="utf-8"))

            # Corrupting control_auth.py core must stop Apache fail-closed!
            events.unlink()
            core.write_bytes(core.read_bytes() + b"# drift\n")
            bad_run = subprocess.run(
                ["/bin/bash", "-c", script_tpl],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertNotEqual(0, bad_run.returncode)
            log_out = events.read_text(encoding="utf-8")
            self.assertIn("stopped", log_out)
            self.assertIn("ERR:", log_out)

    def test_a4_native_load_validates_project_ztp_url_prefix_rejects_docker_static_and_surfaces_renderer_errors(self):
        load_mod = _load_module("v3121_fb7_load_a4", ROOT / "DAY0-Prepare/11-load.py", TOOLS_DIR)
        boundary_mod = _load_module("v3121_fb7_boundary_a4", BOUNDARY_PY, INFRA_DIR)
        systemd_backend = SimpleNamespace(name="systemd")
        supervisor_backend = SimpleNamespace(name="supervisor")

        with tempfile.TemporaryDirectory(prefix="wt21-fb7-a4-") as tmp:
            tdir = Path(tmp).resolve()
            http_root = tdir / "home/opuser/http"
            other_root = tdir / "srv/http-ztp"
            (http_root / "infra/apache").mkdir(parents=True)
            shutil.copy2(BOUNDARY_PY, http_root / "infra/apache/boundary.py")
            conf_file = tdir / "http-ztp-public-boundary.conf"

            # 1) Default /ztp rendered boundary passes on Native.
            default_cfg = boundary_mod.render_apache_public_boundary(http_root, ztp_url_prefix="/ztp")
            conf_file.write_text(default_cfg, encoding="utf-8")
            with mock.patch.multiple(
                load_mod,
                HTTP_ROOT=http_root,
                INFRA_DIR=http_root / "infra",
                APACHE_PUBLIC_BOUNDARY_CONF=conf_file,
            ), redirect_stdout(io.StringIO()):
                load_mod.verify_apache_publication_boundary(
                    runtime_backend=systemd_backend, ztp_url_prefix="/ztp"
                )

            # 2) Custom /custom/ztp-pub rendered boundary passes when project uses /custom/ztp-pub,
            #    and fails on prefix mismatch (/ztp or /other/ztp)!
            custom_cfg = boundary_mod.render_apache_public_boundary(
                http_root, ztp_url_prefix="/custom/ztp-pub"
            )
            self.assertEqual(
                (True, 200),
                _independent_apache_evaluate(
                    custom_cfg, uri="/custom/ztp-pub/ztp-bootstrap_oob.sh", method="GET"
                ),
            )
            conf_file.write_text(custom_cfg, encoding="utf-8")
            with mock.patch.multiple(
                load_mod,
                HTTP_ROOT=http_root,
                INFRA_DIR=http_root / "infra",
                APACHE_PUBLIC_BOUNDARY_CONF=conf_file,
            ), redirect_stdout(io.StringIO()):
                load_mod.verify_apache_publication_boundary(
                    runtime_backend=systemd_backend, ztp_url_prefix="/custom/ztp-pub"
                )
                with self.assertRaisesRegex(load_mod.LoadError, "不一致"):
                    load_mod.verify_apache_publication_boundary(
                        runtime_backend=systemd_backend, ztp_url_prefix="/ztp"
                    )
                with self.assertRaisesRegex(load_mod.LoadError, "不一致"):
                    load_mod.verify_apache_publication_boundary(
                        runtime_backend=systemd_backend, ztp_url_prefix="/other/ztp"
                    )

                # Also resolves /custom/ztp-pub automatically from infra/01-global.yaml when ztp_url_prefix is omitted!
                (http_root / "infra/01-global.yaml").write_text(
                    "common:\n  mgmt:\n    ztp:\n      ztp_url_prefix: /custom/ztp-pub\n",
                    encoding="utf-8",
                )
                load_mod.verify_apache_publication_boundary(runtime_backend=systemd_backend)

            # 3) Boundary rendered for a different HTTP_ROOT (/srv/http-ztp) is rejected!
            other_cfg = boundary_mod.render_apache_public_boundary(
                other_root, ztp_url_prefix="/custom/ztp-pub"
            )
            conf_file.write_text(other_cfg, encoding="utf-8")
            with mock.patch.multiple(
                load_mod,
                HTTP_ROOT=http_root,
                INFRA_DIR=http_root / "infra",
                APACHE_PUBLIC_BOUNDARY_CONF=conf_file,
            ), redirect_stdout(io.StringIO()):
                with self.assertRaisesRegex(load_mod.LoadError, "不一致"):
                    load_mod.verify_apache_publication_boundary(
                        runtime_backend=systemd_backend, ztp_url_prefix="/custom/ztp-pub"
                    )

            # 4) Legacy static /var/www/html config is rejected on BOTH Native (systemd) and container (supervisor),
            #    while dynamic boundary.py config for http_root passes on supervisor too!
            legacy_static = b"# legacy /var/www/html static boundary\nDocumentRoot /var/www/html\n"
            conf_file.write_bytes(legacy_static)
            with mock.patch.multiple(
                load_mod,
                HTTP_ROOT=http_root,
                INFRA_DIR=http_root / "infra",
                APACHE_PUBLIC_BOUNDARY_CONF=conf_file,
            ), redirect_stdout(io.StringIO()):
                for backend_obj in (systemd_backend, supervisor_backend):
                    with self.assertRaisesRegex(load_mod.LoadError, "不一致"):
                        load_mod.verify_apache_publication_boundary(
                            runtime_backend=backend_obj, ztp_url_prefix="/ztp"
                        )
                conf_file.write_text(custom_cfg, encoding="utf-8")
                load_mod.verify_apache_publication_boundary(
                    runtime_backend=supervisor_backend, ztp_url_prefix="/custom/ztp-pub"
                )

            # 5) Renderer exceptions (e.g. forbidden /root HTTP_ROOT or invalid prefix) surface as LoadError, never swallowed!
            conf_file.write_text(default_cfg, encoding="utf-8")
            with mock.patch.multiple(
                load_mod,
                HTTP_ROOT=Path("/root/http"),
                INFRA_DIR=http_root / "infra",
                APACHE_PUBLIC_BOUNDARY_CONF=conf_file,
            ):
                with self.assertRaisesRegex(load_mod.LoadError, "/root"):
                    load_mod.verify_apache_publication_boundary(
                        runtime_backend=systemd_backend, ztp_url_prefix="/ztp"
                    )

    def test_a5_native_load_verifies_paired_control_auth_unit_before_privileged_invocation(self):
        load_mod = _load_module("v3121_fb7_load_a5", ROOT / "DAY0-Prepare/11-load.py", TOOLS_DIR)
        systemd_backend = SimpleNamespace(name="systemd")

        with tempfile.TemporaryDirectory(prefix="wt21-fb7-a5-") as tmp:
            tdir = Path(tmp).resolve()
            install_dir = tdir / "usr/local/lib/http-ztp"
            install_dir.mkdir(parents=True, mode=0o755)
            helper = install_dir / "control-auth.py"
            core = install_dir / "control_auth.py"

            def reset_pair() -> None:
                for p in (helper, core, tdir / "hardlink-alias.py"):
                    if os.path.lexists(p):
                        os.unlink(p)
                shutil.copy2(CONTROL_AUTH_WRAPPER, helper)
                shutil.copy2(CONTROL_AUTH_CORE, core)
                helper.chmod(0o755)
                core.chmod(0o644)

            # 1) Valid paired unit -> both verify_control_auth and verify_monitor_authority pass!
            reset_pair()
            run_recorder = mock.Mock()
            sub_recorder = mock.Mock(return_value=subprocess.CompletedProcess([], 0, stdout="", stderr=""))
            with mock.patch.multiple(
                load_mod,
                CONTROL_AUTH_NATIVE_HELPER=helper,
                sudo_command=lambda *x: list(x),
                run=run_recorder,
                _run_subprocess=sub_recorder,
            ), redirect_stdout(io.StringIO()):
                load_mod.verify_control_auth(runtime_backend=systemd_backend)
                load_mod.verify_monitor_authority(runtime_backend=systemd_backend)
            run_recorder.assert_called_once_with([str(helper), "validate"], dry_run=False)
            sub_recorder.assert_called_once()

            # 2) Missing sibling control_auth.py core -> fails closed BEFORE invoking helper!
            reset_pair()
            core.unlink()
            run_recorder.reset_mock()
            sub_recorder.reset_mock()
            with mock.patch.multiple(
                load_mod,
                CONTROL_AUTH_NATIVE_HELPER=helper,
                sudo_command=lambda *x: list(x),
                run=run_recorder,
                _run_subprocess=sub_recorder,
            ):
                with self.assertRaises(load_mod.LoadError):
                    load_mod.verify_control_auth(runtime_backend=systemd_backend)
                with self.assertRaises(load_mod.LoadError):
                    load_mod.verify_monitor_authority(runtime_backend=systemd_backend)
            run_recorder.assert_not_called()
            sub_recorder.assert_not_called()

            # 3) Single comment/byte appended to installed control_auth.py core -> fails closed BEFORE invoking helper!
            reset_pair()
            core.write_bytes(core.read_bytes() + b"# harmless comment\n")
            with mock.patch.multiple(
                load_mod,
                CONTROL_AUTH_NATIVE_HELPER=helper,
                sudo_command=lambda *x: list(x),
                run=run_recorder,
                _run_subprocess=sub_recorder,
            ):
                with self.assertRaisesRegex(load_mod.LoadError, "hash"):
                    load_mod.verify_control_auth(runtime_backend=systemd_backend)
                with self.assertRaisesRegex(load_mod.LoadError, "hash"):
                    load_mod.verify_monitor_authority(runtime_backend=systemd_backend)
            run_recorder.assert_not_called()
            sub_recorder.assert_not_called()

            # 4) Symlinked or hardlinked (st_nlink > 1) core -> fails closed BEFORE invoking helper!
            reset_pair()
            os.link(core, tdir / "hardlink-alias.py")
            with mock.patch.multiple(
                load_mod,
                CONTROL_AUTH_NATIVE_HELPER=helper,
                sudo_command=lambda *x: list(x),
                run=run_recorder,
                _run_subprocess=sub_recorder,
            ):
                with self.assertRaisesRegex(load_mod.LoadError, "single-link"):
                    load_mod.verify_control_auth(runtime_backend=systemd_backend)
            run_recorder.assert_not_called()

            reset_pair()
            core.unlink()
            core.symlink_to(CONTROL_AUTH_CORE)
            with mock.patch.multiple(
                load_mod,
                CONTROL_AUTH_NATIVE_HELPER=helper,
                sudo_command=lambda *x: list(x),
                run=run_recorder,
                _run_subprocess=sub_recorder,
            ):
                with self.assertRaises(load_mod.LoadError):
                    load_mod.verify_control_auth(runtime_backend=systemd_backend)
            run_recorder.assert_not_called()


class Bug09HostAndInfraTests(unittest.TestCase):
    """Direct and workflow contracts for BUG-09 across ubuntu24_host, infra-setup, check_infra, deploy_infra."""

    @classmethod
    def setUpClass(cls):
        cls.host = _load_module("v3121_ubuntu24_host", UBUNTU_HOST_PY, INFRA_DIR)
        cls.setup_mod = _load_module("v3121_infra_setup_bug09", INFRA_SETUP_PY, INFRA_DIR)
        cls.deploy_mod = _load_module("v3121_deploy_infra", DEPLOY_INFRA_PY, INFRA_DIR)
        cls.check_mod = _load_module("v3121_check_infra", CHECK_INFRA_PY, INFRA_DIR)

    def test_supermicro_and_ami_empty_user_slots_recognized(self):
        supermicro_output = (
            "ID  Name             Callin  Link Auth  IPMI Msg   Channel Priv Limit\n"
            "1   Empty User       true    false      false      NO ACCESS\n"
            "2   ADMIN            true    true       true       ADMINISTRATOR\n"
            "3   (Empty User)     true    false      false      NO ACCESS\n"
            "4   <Empty>          true    false      false      NO ACCESS\n"
            "5   (empty)          false   false      false      NO ACCESS\n"
            "6                    true    false      false      NO ACCESS\n"
        )
        users = self.host.parse_user_list(supermicro_output)
        self.assertEqual(
            [(1, ""), (2, "ADMIN"), (3, ""), (4, ""), (5, ""), (6, "")],
            users,
        )
        self.assertEqual((3, True), self.host.pick_ipmi_user_id(users, "nvis"))
        self.assertEqual((2, False), self.host.pick_ipmi_user_id(users, "ADMIN"))

    def test_ipmi_user_test_script_uses_20_bytes_above_16_and_never_exposes_secret(self):
        default_script = self.host.ipmi_user_test_script(3)
        self.assertIn("ipmitool user test 3 16;", default_script)

        pw16 = "SixteenByteToken"  # 16 ASCII bytes
        self.assertEqual(16, len(pw16.encode("utf-8")))
        script16 = self.host.ipmi_user_test_script(3, pw16)
        self.assertIn("ipmitool user test 3 16;", script16)
        self.assertNotIn(pw16, script16)

        pw19 = "NineteenByteSecret!"  # 19 ASCII bytes (>16, <=20)
        self.assertEqual(19, len(pw19.encode("utf-8")))
        for script20 in (
            self.host.ipmi_user_test_script(4, pw19),
            self.host.ipmi_user_test_script(4, password=pw19),
            self.host.ipmi_user_test_script(4, 20),
            self.host.ipmi_user_test_script(4, password_length=17),
        ):
            self.assertIn("ipmitool user test 4 20;", script20)
            self.assertNotIn(pw19, script20)
            self.assertEqual(
                0,
                subprocess.run(["/bin/bash", "-n"], input=script20, text=True, timeout=10).returncode,
            )

        with self.assertRaises(self.host.HostConfigError):
            self.host.ipmi_user_test_script(4, "X" * 21)
        with self.assertRaises(self.host.HostConfigError):
            self.host.ipmi_user_test_script(4, password_length=21)

    def test_bluefield_lspci_domain_1to1_mst_mapping_and_mlxconfig_current_column(self):
        # 1. Dual BF3 cards across PCI domains + adjacent mst status -v rows (regression for +-1 line bug).
        lspci_multi = (
            "0000:03:00.0 Ethernet controller: Mellanox Technologies MT43244 BlueField-3 integrated ConnectX-7\n"
            "0000:03:00.1 Ethernet controller: Mellanox Technologies MT43244 BlueField-3 integrated ConnectX-7\n"
            "0000:04:00.0 Ethernet controller: Mellanox Technologies MT43244 BlueField-3 integrated ConnectX-7\n"
            "0001:03:00.0 Ethernet controller: Mellanox Technologies MT43244 BlueField-3 integrated ConnectX-7\n"
        )
        pcis = self.setup_mod.parse_bluefield_pci_devices(lspci_multi)
        self.assertEqual(["0000:03:00.0", "0000:04:00.0", "0001:03:00.0"], pcis)

        mst_table = (
            "PCI devices:\n"
            "------------\n"
            "DEVICE_TYPE        MST                           PCI            RDMA    NET    NUMA\n"
            "BlueField3(rev:1)  /dev/mst/mt41692_pciconf0     0000:03:00.0   mlx5_0  net0   0\n"
            "BlueField3(rev:1)  /dev/mst/mt41692_pciconf1     0000:04:00.0   mlx5_2  net1   0\n"
            "BlueField3(rev:1)  /dev/mst/mt41692_pciconf2     0001:03:00.0   mlx5_4  net2   1\n"
        )
        mapping = self.setup_mod.parse_mst_pci_map(mst_table, pcis)
        self.assertEqual(
            {
                "0000:03:00.0": "/dev/mst/mt41692_pciconf0",
                "0000:04:00.0": "/dev/mst/mt41692_pciconf1",
                "0001:03:00.0": "/dev/mst/mt41692_pciconf2",
            },
            mapping,
        )

        # Stanza format with companion pciconf0 + pci_cr0 on card 0 and pciconf1 on card 1.
        mst_stanzas = (
            "MST devices:\n"
            "------------\n"
            "/dev/mst/mt41692_pciconf0         - PCI configuration cycles access.\n"
            "                                   domain:bus:dev.fn=0000:03:00.0 addr.reg=88 data.reg=92\n"
            "/dev/mst/mt41692_pci_cr0          - PCI direct access.\n"
            "                                   domain:bus:dev.fn=0000:03:00.0 bar=0x100000\n"
            "/dev/mst/mt41692_pciconf1         - PCI configuration cycles access.\n"
            "                                   domain:bus:dev.fn=0000:04:00.0 addr.reg=88 data.reg=92\n"
        )
        stanza_map = self.setup_mod.parse_mst_pci_map(
            mst_stanzas, ["0000:03:00.0", "0000:04:00.0"]
        )
        self.assertEqual(
            {
                "0000:03:00.0": "/dev/mst/mt41692_pciconf0",
                "0000:04:00.0": "/dev/mst/mt41692_pciconf1",
            },
            stanza_map,
        )

        # Ambiguous mappings MUST fail closed!
        ambiguous_cases = (
            # Domain-less 03:00.0 when both 0000:03:00.0 and 0001:03:00.0 exist
            (
                "BlueField3 /dev/mst/mt41692_pciconf0 03:00.0 mlx5_0\n",
                ["0000:03:00.0", "0001:03:00.0"],
            ),
            # Same MST node claimed for two different PCI BDFs
            (
                "BlueField3 /dev/mst/mt41692_pciconf0 0000:03:00.0\n"
                "BlueField3 /dev/mst/mt41692_pciconf0 0000:04:00.0\n",
                ["0000:03:00.0", "0000:04:00.0"],
            ),
            # Two distinct pciconf nodes claiming the same PCI BDF
            (
                "BlueField3 /dev/mst/mt41692_pciconf0 0000:03:00.0\n"
                "BlueField3 /dev/mst/mt41692_pciconf1 0000:03:00.0\n",
                ["0000:03:00.0"],
            ),
        )
        for bad_text, expected in ambiguous_cases:
            with self.subTest(bad_text=bad_text), self.assertRaises(self.setup_mod.MstMappingError):
                self.setup_mod.parse_mst_pci_map(bad_text, expected)

        # 2. mlxconfig q reads Current column (first status column), NOT [-1] Next-Boot!
        q_staged = (
            "Configurations:                                      Current         Next Boot\n"
            " *       INTERNAL_CPU_OFFLOAD_ENGINE                 ENABLED(0)      DISABLED(1)\n"
        )
        self.assertEqual(
            ("ENABLED(0)", "DISABLED(1)"),
            self.setup_mod.parse_mlxconfig_offload_engine(q_staged),
        )
        q_three_cols = (
            "Configurations:                                      Default         Current         Next Boot\n"
            " *       INTERNAL_CPU_OFFLOAD_ENGINE                 ENABLED(0)      DISABLED(1)     DISABLED(1)\n"
        )
        self.assertEqual(
            ("DISABLED(1)", "DISABLED(1)"),
            self.setup_mod.parse_mlxconfig_offload_engine(q_three_cols),
        )

        # 3. Live sandbox run: card 0 has Current=ENABLED(0)/Next=DISABLED(1) (staged, needs cold boot),
        #    card 1 has Current=ENABLED(0)/Next=ENABLED(0) (needs mlxconfig set on pciconf1 ONLY),
        #    and ambiguous MST mapping aborts fail-closed before any mlxconfig set!
        with tempfile.TemporaryDirectory(prefix="wt21-bf3-wf-") as tmp:
            box = _MgmtSandbox(Path(tmp), under_home=False)
            box.state["installed"]["mst"] = "1.0"
            box.state["installed"]["doca-host"] = "3.3.0-088000-26.01-ubuntu2404"
            box.state["installed"]["doca-ofed"] = "1.0"
            doca_deb = box.root / "tmp/doca-host_3.3.0-088000-26.01-ubuntu2404_amd64.deb"
            doca_deb.write_text("deb", encoding="utf-8")
            box.state["lspci"] = (
                "0000:03:00.0 Ethernet controller: Mellanox Technologies MT43244 BlueField-3\n"
                "0000:04:00.0 Ethernet controller: Mellanox Technologies MT43244 BlueField-3\n"
            )
            box.state["mst_status"] = (
                "BlueField3(rev:1) /dev/mst/mt41692_pciconf0 0000:03:00.0 mlx5_0\n"
                "BlueField3(rev:1) /dev/mst/mt41692_pciconf1 0000:04:00.0 mlx5_2\n"
            )
            box.state["mlxconfig_by_dev"] = {
                "/dev/mst/mt41692_pciconf0": q_staged,
                "/dev/mst/mt41692_pciconf1": "   INTERNAL_CPU_OFFLOAD_ENGINE    ENABLED(0)    ENABLED(0)\n",
            }
            # Patch doca_metadata_matches via matching dpkg-deb fields in fake tool: skip-doca=False
            # Wait: let's invoke bluefield_mode_check directly via InfraSetup in sandbox or full run:
            setup_obj = self.setup_mod.InfraSetup(
                self.setup_mod.parse_arguments(
                    ["--client", "--non-interactive", "--enable-bluefield-nic", "--apply", "--yes"]
                )
            )
            setup_obj.authorized = True
            setup_obj.began = True
            ran_cmds: list[list[str]] = []

            def fake_output_of(cmd):
                ran_cmds.append([str(x) for x in cmd])
                if cmd == ["lspci", "-D"]:
                    return box.state["lspci"].rstrip("\n")
                if cmd[:1] == ["mst"]:
                    return box.state["mst_status"].rstrip("\n")
                if cmd[:1] == ["mlxconfig"] and cmd[-1] == "q":
                    return box.state["mlxconfig_by_dev"][cmd[2]].rstrip("\n")
                return ""

            def fake_run(cmd, **_kw):
                ran_cmds.append([str(x) for x in cmd])
                return subprocess.CompletedProcess(cmd, 0, "", "")

            buf = io.StringIO()
            with mock.patch.object(setup_obj, "has", return_value=True), \
                 mock.patch.object(setup_obj, "output_of", side_effect=fake_output_of), \
                 mock.patch.object(setup_obj, "run", side_effect=fake_run), \
                 mock.patch("sys.stdout", buf):
                setup_obj.bluefield_mode_check()

            self.assertIn(["lspci", "-D"], ran_cmds)
            set_calls = [c for c in ran_cmds if c[:1] == ["mlxconfig"] and "set" in c]
            # pciconf0 already had Next Boot=DISABLED(1), so only pciconf1 needed `set`, and BOTH
            # cards recorded power-cycle requirement without falsely claiming pciconf0 is already NIC!
            self.assertEqual(
                [["mlxconfig", "-d", "/dev/mst/mt41692_pciconf1", "-y", "set", "INTERNAL_CPU_OFFLOAD_ENGINE=1"]],
                set_calls,
            )
            self.assertTrue(setup_obj.bluefield_mode_changed)
            self.assertIn("/dev/mst/mt41692_pciconf0", setup_obj.changed_mst_devices)
            self.assertIn("/dev/mst/mt41692_pciconf1", setup_obj.changed_mst_devices)
            self.assertNotIn("BF3 [0000:03:00.0] is already in NIC mode", buf.getvalue())
            self.assertIn("power cycle", buf.getvalue().casefold())

            # Ambiguous mst output -> fail closed with SetupExit(1) and ZERO mlxconfig set commands!
            ran_cmds.clear()
            box.state["mst_status"] = (
                "BlueField3(rev:1) /dev/mst/mt41692_pciconf0 0000:03:00.0\n"
                "BlueField3(rev:1) /dev/mst/mt41692_pciconf0 0000:04:00.0\n"
            )
            with mock.patch.object(setup_obj, "has", return_value=True), \
                 mock.patch.object(setup_obj, "output_of", side_effect=fake_output_of), \
                 mock.patch.object(setup_obj, "run", side_effect=fake_run), \
                 mock.patch("sys.stdout", io.StringIO()), \
                 mock.patch("sys.stderr", io.StringIO()):
                with self.assertRaises(self.setup_mod.SetupExit) as ctx:
                    setup_obj.bluefield_mode_check()
            self.assertEqual(1, ctx.exception.code)
            self.assertEqual([], [c for c in ran_cmds if c[:1] == ["mlxconfig"] and "set" in c])

    def test_check_infra_and_deploy_infra_pass_timeout_120_and_handle_timeout_expired(self):
        self.assertEqual(120, self.deploy_mod.REMOTE_SSH_TIMEOUT)
        self.assertEqual(120, self.check_mod.REMOTE_SSH_TIMEOUT)

        observed_timeouts: list[tuple[str, object]] = []

        # 1. deploy_infra: key_login_works, sudo_password_works, prepare_server_access, deploy_server
        def record_deploy_run(command, **kwargs):
            observed_timeouts.append((command[0], kwargs.get("timeout")))
            if command[-1] == "printf '%s' \"$HOME\"":
                return SimpleNamespace(returncode=0, stdout="/home/opuser", stderr="")
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        with tempfile.TemporaryDirectory(prefix="wt21-timeout-wf-") as tmp:
            tdir = Path(tmp)
            for src in (INFRA_SETUP_PY, UBUNTU_HOST_PY, INFRA_TEARDOWN_SH, INFRA_DIR / "infra-neutral.conf"):
                shutil.copy2(src, tdir / src.name)
            (tdir / "infra-runtime.conf").write_text("local_http_enabled=false\n", encoding="utf-8")

            with mock.patch.object(self.deploy_mod.subprocess, "run", side_effect=record_deploy_run), \
                 mock.patch("sys.stdout", io.StringIO()):
                self.assertTrue(self.deploy_mod.key_login_works("192.0.2.21", "opuser", None))
                self.assertTrue(self.deploy_mod.sudo_password_works("192.0.2.21", "opuser", None, "pw"))
                self.deploy_mod.prepare_server_access(
                    {"hostname": "srv01", "address": "192.0.2.21"}, "opuser", None
                )
                self.deploy_mod.deploy_server(
                    {"hostname": "srv01", "address": "192.0.2.21"},
                    "opuser",
                    None,
                    tdir / "infra-setup.py",
                    tdir / "infra-teardown.sh",
                    tdir / "infra-runtime.conf",
                    tdir / "infra-neutral.conf",
                    tdir / "srv01.log",
                )

            self.assertTrue(observed_timeouts)
            for tool_name, timeout_val in observed_timeouts:
                self.assertIn(tool_name, {"ssh", "scp"})
                self.assertEqual(120, timeout_val, f"{tool_name} missing timeout=120")

            # Verify key_login_works returns False cleanly on TimeoutExpired.
            with mock.patch.object(
                self.deploy_mod.subprocess,
                "run",
                side_effect=subprocess.TimeoutExpired(["ssh"], 120),
            ):
                self.assertFalse(self.deploy_mod.key_login_works("192.0.2.21", "opuser", None))
                self.assertFalse(self.deploy_mod.sudo_password_works("192.0.2.21", "opuser", None, "pw"))

            # 2. check_infra: prepare_check_access + collect_server ssh/scp all pass timeout=120
            observed_timeouts.clear()
            probe_stdout = (
                "public.status=completed\n"
                "public.last_action=setup\n"
                "public.exit_code=0\n"
                "system.os_id=ubuntu\n"
                "system.os_version=24.04\n"
                "run_info.status=completed\n"
                "run_info.expected_dns=192.0.2.53\n"
                "run_info.expected_ntp=192.0.2.123\n"
                "run_info.expected_timezone=Asia/Taipei\n"
                "packages.missing=\n"
                "privileged.available=true\n"
                "effective.dns=192.0.2.53\n"
                "effective.ntp=192.0.2.123\n"
                "effective.timezone=Asia/Taipei\n"
                "log.owner.kind=unassigned\n"
                "log.file=logs/infra-setup-20261218_010203.log\n"
            )

            def record_check_run(command, **kwargs):
                observed_timeouts.append((command[0], kwargs.get("timeout")))
                if command[0] == "scp":
                    Path(command[-1]).write_text("remote log\n", encoding="utf-8")
                    return subprocess.CompletedProcess(command, 0, "", "")
                if command[-1] == "printf '%s' \"$HOME\"":
                    return subprocess.CompletedProcess(command, 0, "/home/opuser", "")
                return subprocess.CompletedProcess(command, 0, probe_stdout, "")

            out_dir = tdir / "collected"
            out_dir.mkdir()
            with mock.patch.object(self.check_mod, "key_login_works", return_value=True), \
                 mock.patch.object(self.check_mod.subprocess, "run", side_effect=record_check_run), \
                 mock.patch("sys.stdout", io.StringIO()):
                self.check_mod.prepare_check_access(
                    {"hostname": "srv01", "address": "192.0.2.21"}, "opuser", None
                )
                collected = self.check_mod.collect_server(
                    {"hostname": "srv01", "address": "192.0.2.21"}, "opuser", None, out_dir
                )

            self.assertEqual("OK", collected["severity"])
            self.assertGreaterEqual(len(observed_timeouts), 4)
            for tool_name, timeout_val in observed_timeouts:
                self.assertIn(tool_name, {"ssh", "scp"})
                self.assertEqual(120, timeout_val, f"check_infra {tool_name} missing timeout=120")

            # Verify check_infra.main catches subprocess.TimeoutExpired per server without crashing.
            fake_args = SimpleNamespace(
                user="opuser",
                identity=None,
                devices_file=tdir / "devices.csv",
                hosts=None,
                output_dir=tdir / "timeout-reports",
                clients_only=True,
            )
            with mock.patch.object(self.check_mod, "parse_args", return_value=fake_args), \
                 mock.patch.object(
                     self.check_mod,
                     "load_servers",
                     return_value=[{"hostname": "hung01", "address": "192.0.2.99"}],
                 ), \
                 mock.patch.object(
                     self.check_mod,
                     "prepare_check_access",
                     return_value=("opuser", False),
                 ), \
                 mock.patch.object(
                     self.check_mod,
                     "collect_server",
                     side_effect=subprocess.TimeoutExpired(["ssh", "opuser@192.0.2.99"], 120),
                 ), \
                 mock.patch("sys.stdout", io.StringIO()), \
                 mock.patch("sys.stderr", io.StringIO()):
                rc = self.check_mod.main()
            self.assertEqual(1, rc)
            summaries = list((tdir / "timeout-reports").glob("*/summary.json"))
            self.assertEqual(1, len(summaries))
            summary = json.loads(summaries[0].read_text(encoding="utf-8"))
            self.assertEqual("ERROR", summary["devices"][0]["severity"])


if __name__ == "__main__":
    unittest.main()
