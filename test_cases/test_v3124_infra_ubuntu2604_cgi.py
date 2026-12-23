#!/usr/bin/env python3
"""v3.1.24 WT-24-1A direct & workflow tests: P0 Apache CGI +ExecCGI (#15) and Ubuntu 26.04 / Python 3.14 (#2).

Covers:
1. `#15` Apache CGI execution fix in `infra/apache/boundary.py`:
   - `<Directory "/usr/lib/cgi-bin">` includes `Options -Indexes +ExecCGI` while keeping
     `AllowOverride None`, default `Require all denied`, and per-script Basic auth (`nvis` RW, `admin` RO).
   - Static asset directories (`/var/www`, `<HTTP_ROOT>`, `<HTTP_ROOT>/ztp*`, `<HTTP_ROOT>/apps*`,
     `<HTTP_ROOT>/monitor`, `<HTTP_ROOT>/monitor/99-output-p2p`) keep `Options -Indexes` without `+ExecCGI`.
2. `#2` Official support for Ubuntu 26.04 LTS (`resolute`) and Python 3.14 (`cp314`):
   - `infra/apache/boundary.py`: local APT allowlist admits `ubuntu-26.04/{amd64,arm64}` while denying
     unsupported OS paths (`ubuntu-20.04`, `ubuntu-18.04`, `debian-12`).
   - `infra/infra-setup.py`: `detect_platform()` admits Ubuntu `26.04` (`resolute`), sets `ubuntu_tag="2604"`
     and `repo_relative_path="ubuntu-26.04/{arch}"`, and rejects unsupported OS/codename combinations.
   - `infra/deploy_infra.py`: `http_service_works()` probes `ubuntu-26.04/{amd64,arm64}/Packages.gz`.
   - `infra/check_infra.py`: `classify()` and `remote_probe_script()` admit Ubuntu `26.04` (`resolute`)
     and reject unsupported OSes (Debian, CentOS, Ubuntu 18.04/20.04).
   - `infra/dependencies.json` & `infra/deps.py`: `native` target admits Python `3.14`, `platforms`
     registers `linux-cp314-{x86_64,aarch64}`, and `WORKSTATION_PYTHON_VERSIONS` / offline `--wheelhouse`
     admits Python `3.14` (`cp314`) while rejecting `3.8` / `3.15`.
3. Cross-script workflow:
   - `deploy_infra.py --prepare-only` -> `infra-setup.py --mgmt` on Ubuntu `26.04` (`resolute`) ->
     `infra/apache/boundary.py` -> `check_infra.py::classify`.
"""

from __future__ import annotations

from contextlib import redirect_stdout
import gzip
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock
import urllib.error


ROOT = Path(__file__).resolve().parents[1]
INFRA_DIR = ROOT / "infra"
TOOLS_DIR = ROOT / "tools"
BOUNDARY_PY = INFRA_DIR / "apache/boundary.py"
INFRA_SETUP_PY = INFRA_DIR / "infra-setup.py"
DEPLOY_INFRA_PY = INFRA_DIR / "deploy_infra.py"
CHECK_INFRA_PY = INFRA_DIR / "check_infra.py"
DEPS_PY = INFRA_DIR / "deps.py"
DEPENDENCIES_JSON = INFRA_DIR / "dependencies.json"
UBUNTU_HOST_PY = INFRA_DIR / "ubuntu24_host.py"
INFRA_TEARDOWN_SH = INFRA_DIR / "infra-teardown.sh"
CONTROL_AUTH_WRAPPER = TOOLS_DIR / "control-auth.py"
CONTROL_AUTH_CORE = TOOLS_DIR / "control_auth.py"


def _tmp_parent() -> Path:
    base = Path(os.environ.get("HTTP_TEST_OWNED_ROOT") or os.environ.get("TMPDIR") or "/tmp")
    base.mkdir(parents=True, exist_ok=True)
    return base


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


def _extract_directory_blocks(config: str) -> dict[str, str]:
    blocks: dict[str, str] = {}
    for match in re.finditer(
        r'^<Directory "([^"]+)">\n(.*?)^</Directory>$',
        config,
        re.MULTILINE | re.DOTALL,
    ):
        blocks[match.group(1)] = match.group(2)
    return blocks


def _extract_directory_match_blocks(config: str) -> dict[str, str]:
    blocks: dict[str, str] = {}
    for match in re.finditer(
        r'^<DirectoryMatch "([^"]+)">\n(.*?)^</DirectoryMatch>$',
        config,
        re.MULTILINE | re.DOTALL,
    ):
        blocks[match.group(1)] = match.group(2)
    return blocks


def _write_fake_cp314_python(directory: Path) -> Path:
    script = directory / "fakepy314"
    code = f"""#!{sys.executable}
import json, os, sys
from pathlib import Path

args = sys.argv[1:]
log = os.environ.get("FAKE_PY_LOG")
if log:
    with open(log, "a", encoding="utf-8") as fh:
        fh.write(json.dumps([str(Path(__file__))] + args) + "\\n")
while args and args[0] in ("-I", "-B", "-s", "-E"):
    args = args[1:]
if args[:1] == ["-c"]:
    if args[1].startswith("# deps-identity"):
        own = Path(__file__).resolve().parents[1] / "fake-identity.json"
        print(own.read_text(encoding="utf-8") if (own.parent / "pyvenv.cfg").is_file() and own.is_file()
              else os.environ["FAKE_PY_IDENTITY"])
        sys.exit(0)
    if args[1].startswith("# deps-import-probe"):
        sys.exit(0)
    sys.exit(3)
if args[:2] == ["-m", "venv"]:
    target = Path(args[-1])
    identity = json.loads(os.environ["FAKE_PY_IDENTITY"])
    ver = identity["version"]
    site = target / f"lib/python{{ver}}/site-packages"
    (target / "bin").mkdir(parents=True, exist_ok=True)
    site.mkdir(parents=True, exist_ok=True)
    sys_pkg = "true" if "--system-site-packages" in args else "false"
    (target / "pyvenv.cfg").write_text(
        f"home = /usr/bin\\ninclude-system-site-packages = {{sys_pkg}}\\nversion = {{ver}}.0\\n",
        encoding="utf-8",
    )
    (target / "fake-identity.json").write_text(json.dumps(identity), encoding="utf-8")
    py_bin = target / "bin/python"
    py_bin.write_bytes(Path(__file__).read_bytes())
    py_bin.chmod(0o755)
    pip_info = site / "pip-25.0.dist-info"
    pip_info.mkdir(exist_ok=True)
    (pip_info / "METADATA").write_text("Name: pip\\nVersion: 25.0\\n\\n", encoding="utf-8")
    sys.exit(0)
if args[:2] == ["-m", "pip"]:
    venv = Path(__file__).resolve().parents[1]
    site = sorted(venv.glob("lib/python*/site-packages"))[0]
    rest = [a for a in args[2:] if a != "--isolated"]
    if rest[:1] == ["--version"]:
        print("pip 25.0")
        sys.exit(0)
    if rest[:1] == ["install"]:
        specs = []
        if "-r" in rest:
            req_file = Path(rest[rest.index("-r") + 1])
            for raw in req_file.read_text(encoding="utf-8").splitlines():
                s = raw.strip()
                if s and not s.startswith(("#", "--")) and "==" in s:
                    specs.append(s.split()[0])
        else:
            idx = 1
            while idx < len(rest):
                tok = rest[idx]
                if tok in ("--find-links", "-f"):
                    idx += 2
                    continue
                if not tok.startswith("-") and "==" in tok:
                    specs.append(tok)
                idx += 1
        for spec in specs:
            nm, ver = spec.split("==", 1)
            info = site / f"{{nm.replace('-', '_')}}-{{ver}}.dist-info"
            info.mkdir(exist_ok=True)
            (info / "METADATA").write_text(
                f"Metadata-Version: 2.1\\nName: {{nm}}\\nVersion: {{ver}}\\n\\n",
                encoding="utf-8",
            )
        sys.exit(0)
sys.exit(4)
"""
    script.write_text(code, encoding="utf-8")
    script.chmod(0o755)
    return script


class ApacheCgiAndAptBoundaryDirectTests(unittest.TestCase):
    """Direct tests for #15 CGI +ExecCGI and #2 Ubuntu 26.04 APT allowlist in infra/apache/boundary.py."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.boundary = _load_module("v3124_boundary", BOUNDARY_PY, INFRA_DIR)
        cls.k4_tests = _load_module(
            "v3124_k4_eval_helper",
            ROOT / "test_cases/test_v3121_apache_alias_k4.py",
            ROOT,
        )

    def test_cgi_bin_enables_execcgi_while_static_directories_never_enable_execcgi(self) -> None:
        for http_root in ("/home/opuser/http", "/srv/http-ztp"):
            with self.subTest(http_root=http_root):
                rendered = self.boundary.render_apache_public_boundary(http_root)
                dir_blocks = _extract_directory_blocks(rendered)
                dir_match_blocks = _extract_directory_match_blocks(rendered)

                self.assertIn("/usr/lib/cgi-bin", dir_blocks)
                cgi_body = dir_blocks["/usr/lib/cgi-bin"]
                top_cgi_body = re.sub(
                    r"<FilesMatch\s+[^>]+>.*?</FilesMatch>",
                    "",
                    cgi_body,
                    flags=re.DOTALL,
                )
                self.assertRegex(
                    top_cgi_body,
                    re.compile(r"^\s*Options -Indexes \+ExecCGI\s*$", re.MULTILINE),
                )
                self.assertRegex(
                    top_cgi_body,
                    re.compile(r"^\s*AllowOverride None\s*$", re.MULTILINE),
                )
                self.assertRegex(
                    top_cgi_body,
                    re.compile(r"^\s*Require all denied\s*$", re.MULTILINE),
                )
                self.assertIn(
                    '<FilesMatch "^(?:ztp-monitor-control|switch-collection-control|manual-ztp-control)$">',
                    cgi_body,
                )

                static_dirs = {
                    path: body
                    for path, body in dir_blocks.items()
                    if path != "/usr/lib/cgi-bin"
                }
                self.assertGreaterEqual(len(static_dirs), 10)
                for path, body in static_dirs.items():
                    with self.subTest(static_dir=path):
                        self.assertIn("Options -Indexes", body)
                        self.assertNotIn("ExecCGI", body)

                self.assertEqual(1, len(dir_match_blocks))
                for pattern, body in dir_match_blocks.items():
                    with self.subTest(static_dir_match=pattern):
                        self.assertIn("Options -Indexes", body)
                        self.assertNotIn("ExecCGI", body)

    def test_ubuntu_2604_apt_paths_are_allowed_and_unsupported_distros_remain_denied(self) -> None:
        config = self.boundary.render_apache_public_boundary("/srv/http-ztp")
        eval_fn = self.k4_tests._independent_apache_evaluate

        allowed_apt_uris = (
            "/apps/ubuntu-22.04/amd64/Packages.gz",
            "/apps/ubuntu-24.04/amd64/Packages.gz",
            "/apps/ubuntu-26.04/amd64/Packages.gz",
            "/apps/ubuntu-26.04/arm64/Packages.gz",
            "/apps/ubuntu-26.04/amd64/Packages",
            "/apps/ubuntu-26.04/amd64/Release",
            "/apps/ubuntu-26.04/amd64/InRelease",
            "/apps/ubuntu-26.04/amd64/lldpd_1.0.18-1ubuntu1_amd64.deb",
        )
        for uri in allowed_apt_uris:
            for method in ("GET", "HEAD"):
                with self.subTest(uri=uri, method=method):
                    self.assertEqual((True, 200), eval_fn(config, uri=uri, method=method))
            with self.subTest(uri=uri, method="POST"):
                ok, _status = eval_fn(config, uri=uri, method="POST")
                self.assertFalse(ok)

        denied_apt_uris = (
            "/apps/ubuntu-18.04/amd64/Packages.gz",
            "/apps/ubuntu-20.04/amd64/Packages.gz",
            "/apps/ubuntu-25.10/amd64/Packages.gz",
            "/apps/debian-12/amd64/Packages.gz",
            "/apps/ubuntu-26.04/riscv64/Packages.gz",
            "/apps/ubuntu-26.04/amd64/partial/lldpd.deb",
        )
        for uri in denied_apt_uris:
            with self.subTest(denied_uri=uri):
                self.assertEqual((False, 403), eval_fn(config, uri=uri, method="GET"))


class Ubuntu2604AndPython314DirectAdmissionTests(unittest.TestCase):
    """Direct OS/runtime admission tests across infra-setup.py, deploy_infra.py, check_infra.py, deps.py."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.setup_mod = _load_module("v3124_infra_setup", INFRA_SETUP_PY, INFRA_DIR)
        cls.deploy_mod = _load_module("v3124_deploy_infra", DEPLOY_INFRA_PY, INFRA_DIR)
        cls.check_mod = _load_module("v3124_check_infra", CHECK_INFRA_PY, INFRA_DIR)
        cls.deps_mod = _load_module("v3124_deps", DEPS_PY, ROOT)

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="wt24-1a-direct-", dir=_tmp_parent())
        self.addCleanup(self._tmp.cleanup)
        self.workdir = Path(self._tmp.name).resolve()

    def test_infra_setup_detect_platform_admits_ubuntu_2604_resolute_and_rejects_unsupported(self) -> None:
        accepted_cases = (
            (
                'ID=ubuntu\nVERSION_ID="26.04"\nVERSION_CODENAME=resolute\nPRETTY_NAME="Ubuntu 26.04 LTS"\n',
                "x86_64",
                "26.04",
                "2604",
                "ubuntu-26.04/amd64",
            ),
            (
                'ID=ubuntu\nVERSION_ID="26.04"\nPRETTY_NAME="Ubuntu 26.04.1 LTS"\n',
                "aarch64",
                "26.04",
                "2604",
                "ubuntu-26.04/arm64",
            ),
            (
                'ID=ubuntu\nVERSION_CODENAME=resolute\nPRETTY_NAME="Ubuntu Resolute Raccoon"\n',
                "x86_64",
                "26.04",
                "2604",
                "ubuntu-26.04/amd64",
            ),
            (
                'ID=ubuntu\nVERSION_ID="24.04"\nVERSION_CODENAME=noble\nPRETTY_NAME="Ubuntu 24.04 LTS"\n',
                "x86_64",
                "24.04",
                "2404",
                "ubuntu-24.04/amd64",
            ),
            (
                'ID=ubuntu\nVERSION_ID="22.04"\nVERSION_CODENAME=jammy\nPRETTY_NAME="Ubuntu 22.04 LTS"\n',
                "x86_64",
                "22.04",
                "2204",
                "ubuntu-22.04/amd64",
            ),
        )
        for idx, (os_rel, machine, exp_ver, exp_tag, exp_repo) in enumerate(accepted_cases):
            with self.subTest(case=idx, exp_ver=exp_ver, machine=machine):
                fake_root = self.workdir / f"ok-{idx}"
                (fake_root / "etc").mkdir(parents=True)
                (fake_root / "etc/os-release").write_text(os_rel, encoding="utf-8")
                inst = self.setup_mod.InfraSetup(self.setup_mod.parse_arguments(["--mgmt"]))
                with mock.patch.object(self.setup_mod, "HOST_ROOT", fake_root), \
                        mock.patch.object(inst, "output_of", return_value=machine):
                    inst.detect_platform()
                self.assertEqual(exp_ver, inst.version_id)
                self.assertEqual(exp_tag, inst.ubuntu_tag)
                self.assertEqual(exp_repo, inst.repo_relative_path)
                self.assertEqual(inst.apps_root / exp_repo, inst.apps_dir)

        rejected_cases = (
            'ID=ubuntu\nVERSION_ID="18.04"\nVERSION_CODENAME=bionic\nPRETTY_NAME="Ubuntu 18.04 LTS"\n',
            'ID=ubuntu\nVERSION_ID="20.04"\nVERSION_CODENAME=focal\nPRETTY_NAME="Ubuntu 20.04 LTS"\n',
            'ID=ubuntu\nVERSION_ID="25.10"\nPRETTY_NAME="Ubuntu 25.10"\n',
            'ID=debian\nVERSION_ID="12"\nVERSION_CODENAME=bookworm\nPRETTY_NAME="Debian GNU/Linux 12"\n',
            'ID=centos\nVERSION_ID="9"\nPRETTY_NAME="CentOS Stream 9"\n',
            'ID=ubuntu\nVERSION_ID="26.04"\nVERSION_CODENAME=focal\nPRETTY_NAME="Tampered OS"\n',
        )
        for idx, bad_os in enumerate(rejected_cases):
            with self.subTest(rejected=idx, os_release=bad_os.splitlines()[1]):
                fake_root = self.workdir / f"bad-{idx}"
                (fake_root / "etc").mkdir(parents=True)
                (fake_root / "etc/os-release").write_text(bad_os, encoding="utf-8")
                inst = self.setup_mod.InfraSetup(self.setup_mod.parse_arguments(["--client"]))
                with mock.patch.object(self.setup_mod, "HOST_ROOT", fake_root), \
                        mock.patch.object(inst, "output_of", return_value="x86_64"), \
                        mock.patch("sys.stderr", io.StringIO()):
                    with self.assertRaises(self.setup_mod.SetupExit) as ctx:
                        inst.detect_platform()
                self.assertEqual(1, ctx.exception.code)

    def test_deploy_infra_http_service_works_probes_ubuntu_2604_repositories(self) -> None:
        probed_urls: list[str] = []

        def fake_urlopen_2604_arm64(request, timeout=3.0):
            probed_urls.append(request.full_url)
            if request.full_url.endswith("/ubuntu-26.04/arm64/Packages.gz"):
                resp = mock.MagicMock()
                resp.__enter__.return_value.status = 200
                return resp
            raise urllib.error.HTTPError(request.full_url, 404, "Not Found", hdrs=None, fp=None)

        with mock.patch.object(self.deploy_mod.urllib.request, "urlopen", side_effect=fake_urlopen_2604_arm64):
            self.assertTrue(self.deploy_mod.http_service_works("192.0.2.10", port=8080))

        self.assertIn(
            "http://192.0.2.10:8080/apps/ubuntu-26.04/amd64/Packages.gz",
            probed_urls,
        )
        self.assertIn(
            "http://192.0.2.10:8080/apps/ubuntu-26.04/arm64/Packages.gz",
            probed_urls,
        )

        with mock.patch.object(
            self.deploy_mod.urllib.request,
            "urlopen",
            side_effect=urllib.error.URLError("offline"),
        ):
            self.assertFalse(self.deploy_mod.http_service_works("192.0.2.10", port=8080))

    def test_check_infra_admits_ubuntu_2604_resolute_and_rejects_unsupported_os(self) -> None:
        self.assertEqual({"22.04", "24.04", "26.04"}, set(self.check_mod.SUPPORTED_UBUNTU_VERSIONS))
        probe_script = self.check_mod.remote_probe_script()
        self.assertIn("VERSION_CODENAME", probe_script)

        base_healthy = {
            "public.status": "completed",
            "public.last_action": "setup",
            "public.exit_code": "0",
            "system.os_id": "ubuntu",
            "system.os_version": "26.04",
            "system.os_codename": "resolute",
            "run_info.status": "completed",
            "run_info.expected_dns": "192.0.2.53",
            "run_info.expected_ntp": "192.0.2.123",
            "run_info.expected_timezone": "Etc/UTC",
            "packages.missing": "",
            "privileged.available": "true",
            "effective.dns": "192.0.2.53",
            "effective.ntp": "192.0.2.123",
            "effective.timezone": "Etc/UTC",
        }
        self.assertEqual(("OK", []), self.check_mod.classify(base_healthy))

        codename_only = dict(base_healthy, **{"system.os_version": "unknown", "system.os_codename": "resolute"})
        self.assertEqual(("OK", []), self.check_mod.classify(codename_only))

        for bad_patch in (
            {"system.os_id": "ubuntu", "system.os_version": "20.04", "system.os_codename": "focal"},
            {"system.os_id": "ubuntu", "system.os_version": "18.04", "system.os_codename": "bionic"},
            {"system.os_id": "debian", "system.os_version": "12", "system.os_codename": "bookworm"},
            {"system.os_id": "centos", "system.os_version": "9", "system.os_codename": ""},
            {"system.os_id": "ubuntu", "system.os_version": "26.04", "system.os_codename": "focal"},
        ):
            with self.subTest(bad_patch=bad_patch):
                sev, issues = self.check_mod.classify(dict(base_healthy, **bad_patch))
                self.assertEqual("ERROR", sev)
                self.assertTrue(any("Ubuntu" in item for item in issues), issues)

    def test_deps_and_table_admit_python_314_cp314_and_preserve_canonical_json(self) -> None:
        table = self.deps_mod.load_table(ROOT)
        self.assertEqual(["3.10", "3.12", "3.14"], table["targets"]["native"]["python"])
        self.assertIn("linux-cp314-x86_64", table["platforms"])
        self.assertIn("linux-cp314-aarch64", table["platforms"])
        self.assertIn("3.14", self.deps_mod.WORKSTATION_PYTHON_VERSIONS)
        self.assertTrue(self.deps_mod.is_supported_workstation_python("3.14"))
        self.assertTrue(self.deps_mod.is_supported_workstation_python((3, 14)))
        self.assertTrue(self.deps_mod.is_supported_workstation_python("cp314"))
        self.assertFalse(self.deps_mod.is_supported_workstation_python("3.8"))
        self.assertFalse(self.deps_mod.is_supported_workstation_python("3.15"))
        self.assertEqual("3.14", self.deps_mod.platform_python_version("linux-cp314-x86_64"))
        self.assertEqual("3.14", self.deps_mod.platform_python_version("linux-cp314-aarch64"))

        # Native and local-test interpreter checks pass on Python 3.14:
        for target_name in ("native", "local-test", "ci"):
            with self.subTest(target=target_name):
                report = self.deps_mod.Report()
                with mock.patch.object(self.deps_mod.sys, "version_info", (3, 14, 0, "final", 0)), \
                        mock.patch.object(self.deps_mod.sys, "prefix", "/usr"), \
                        mock.patch.object(self.deps_mod.sys, "base_prefix", "/usr"):
                    self.deps_mod._check_interpreter(target_name, table["targets"][target_name], report)
                self.assertTrue(report.ok, report.render())

        # Offline wheelhouse installation succeeds with cp314 wheels on linux-cp314-x86_64:
        fake_py = _write_fake_cp314_python(self.workdir)
        cp314_ident = json.dumps({
            "implementation": "CPython",
            "system": "linux",
            "machine": "x86_64",
            "version": "3.14",
        })
        self.assertEqual(
            "linux-cp314-x86_64",
            subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-c",
                    f"import sys; sys.path.insert(0, {str(ROOT)!r}); from infra import deps; "
                    f"print(deps.probe_platform({str(fake_py)!r}))",
                ],
                env={**os.environ, "FAKE_PY_IDENTITY": cp314_ident, "PYTHONDONTWRITEBYTECODE": "1"},
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=30,
                check=True,
            ).stdout.strip(),
        )

        wh_dir = self.workdir / "wheelhouse-cp314"
        wh_dir.mkdir()
        ibsw_pins = self.deps_mod.resolve_offline_pins(table, target_name="venv-ibsw-upgrade")
        for name, version in ibsw_pins:
            whl_name = f"{name.replace('-', '_')}-{version}-cp314-cp314-manylinux_2_17_x86_64.whl"
            (wh_dir / whl_name).write_bytes(b"PK\x03\x04cp314-wheel")

        home_dir = self.workdir / "home-314"
        home_dir.mkdir()
        install_res = subprocess.run(
            [
                sys.executable,
                "-B",
                str(DEPS_PY),
                "install",
                "--target",
                "venv-ibsw-upgrade",
                "--python",
                str(fake_py),
                "--wheelhouse",
                str(wh_dir),
            ],
            cwd=ROOT,
            env={
                **os.environ,
                "HOME": str(home_dir),
                "FAKE_PY_IDENTITY": cp314_ident,
                "PYTHONDONTWRITEBYTECODE": "1",
            },
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        self.assertEqual(0, install_res.returncode, install_res.stdout + install_res.stderr)
        self.assertIn("== venv-ibsw-upgrade: OK", install_res.stdout)

    def test_p1_2_operator_home_0700_not_widened_and_rx_acl_accepted(self) -> None:
        setup_mod = _load_module("v3124_p1_2_infra_setup", INFRA_SETUP_PY, INFRA_DIR)
        home_dir = self.workdir / "op-home-0700"
        home_dir.mkdir(mode=0o700)
        os.chmod(home_dir, 0o700)

        ctx = setup_mod.InfraSetup.__new__(setup_mod.InfraSetup)
        ctx.apply = True
        ctx.changes = []
        ctx.warnings = []
        ctx.operator_home_traversal_targets = lambda: (home_dir, [home_dir])
        ctx.has = lambda cmd: cmd in {"getfacl", "setfacl"}
        ctx.warn = lambda msg: ctx.warnings.append(msg)
        ctx.success = lambda _msg: None
        ctx.change = lambda desc: (ctx.changes.append(desc) or True)

        # 1) Accept user:www-data:r-x (as well as --x), reject r-- and rwx
        for acl_out, expected in (
            ("user::rwx\nuser:www-data:--x\ngroup::---\nmask::--x\nother::---\n", True),
            ("user::rwx\nuser:www-data:r-x\ngroup::r-x\nmask::r-x\nother::---\n", True),
            ("user::rwx\nuser:www-data:r-x\t#effective:r-x\nmask::r-x\n", True),
            ("user::rwx\nuser:www-data:r-x\t#effective:r--\nmask::r--\n", False),
            ("user::rwx\nuser:www-data:r--\nmask::r--\n", False),
            ("user::rwx\nuser:www-data:rwx\nmask::rwx\n", False),
        ):
            ctx.run = lambda _cmd, **_kw: subprocess.CompletedProcess(["getfacl"], 0, acl_out, "")
            self.assertEqual(expected, ctx.has_www_data_traverse_acl(home_dir), acl_out)

        # 2) 0700 home with valid r-x ACL: mode stays 0700 (NEVER widened to 0750!)
        ctx.run = lambda _cmd, **_kw: subprocess.CompletedProcess(
            ["getfacl"], 0, "user::rwx\nuser:www-data:r-x\ngroup::---\nmask::r-x\nother::---\n", ""
        )
        ctx.ensure_operator_home_traversal(require_acl=True)
        self.assertEqual(0o700, stat.S_IMODE(home_dir.stat().st_mode))
        self.assertEqual([], ctx.changes)

        # 3) 0727 home: narrowed via `& 0o750` -> `0700`, never widened to `0750`!
        os.chmod(home_dir, 0o727)
        ctx.ensure_operator_home_traversal(require_acl=True)
        self.assertEqual(0o700, stat.S_IMODE(home_dir.stat().st_mode))

        # 4) 0755 home: narrowed via `& 0o750` -> `0750`!
        os.chmod(home_dir, 0o755)
        ctx.ensure_operator_home_traversal(require_acl=True)
        self.assertEqual(0o750, stat.S_IMODE(home_dir.stat().st_mode))


class Ubuntu2604AndApacheBoundaryWorkflowTests(unittest.TestCase):
    """Cross-script workflow: deploy_infra.py -> infra-setup.py (Ubuntu 26.04 resolute) -> boundary.py -> check_infra.py."""

    def test_ubuntu_2604_mgmt_setup_publishes_cgi_boundary_and_passes_check_infra(self) -> None:
        k4_mod = _load_module(
            "v3124_wf_k4",
            ROOT / "test_cases/test_v3121_apache_alias_k4.py",
            ROOT,
        )
        deploy_mod = _load_module("v3124_wf_deploy", DEPLOY_INFRA_PY, INFRA_DIR)
        check_mod = _load_module("v3124_wf_check", CHECK_INFRA_PY, INFRA_DIR)
        boundary_mod = _load_module("v3124_wf_boundary", BOUNDARY_PY, INFRA_DIR)

        with tempfile.TemporaryDirectory(prefix="wt24-1a-wf-", dir=_tmp_parent()) as tmp:
            base = Path(tmp).resolve()
            box = k4_mod._MgmtSandbox(base, under_home=False)
            shutil.copy2(INFRA_TEARDOWN_SH, box.infra / "infra-teardown.sh")
            (box.infra / "02-devices_config.csv").write_text(
                "hostname,type,eth0_ip\nclient01.example.invalid,server_mgmt,192.0.2.21\n",
                encoding="utf-8",
            )
            # Configure the host sandbox as Ubuntu 26.04 LTS (resolute) with RFC 5737 / example.invalid identity:
            (box.root / "etc/os-release").write_text(
                'ID=ubuntu\nVERSION_ID="26.04"\nVERSION_CODENAME=resolute\n'
                'UBUNTU_CODENAME=resolute\nPRETTY_NAME="Ubuntu 26.04 LTS"\n',
                encoding="utf-8",
            )

            # 1. deploy_infra.py --prepare-only detects Ubuntu 26.04 APT repo via HTTP HEAD probe:
            prep_args = SimpleNamespace(
                global_file=box.infra / "01-global.yaml",
                devices_file=box.infra / "02-devices_config.csv",
                setup_script=box.infra / "infra-setup.py",
                teardown_script=box.infra / "infra-teardown.sh",
                teardown=False,
                http_server_ip="192.0.2.10",
                user="opuser",
                identity=None,
                hosts=None,
                prepare_only=True,
                dry_run=False,
                max_workers=1,
                load_components_v1=None,
            )

            def only_2604_repo_live(request, timeout=3.0):
                if request.full_url == "http://192.0.2.10/apps/ubuntu-26.04/amd64/Packages.gz":
                    resp = mock.MagicMock()
                    resp.__enter__.return_value.status = 200
                    return resp
                raise urllib.error.HTTPError(request.full_url, 404, "Not Found", hdrs=None, fp=None)

            with mock.patch.object(deploy_mod, "parse_args", return_value=prep_args), \
                    mock.patch.object(deploy_mod, "_local_ipv4_addresses", return_value={"192.0.2.10"}), \
                    mock.patch.object(deploy_mod.urllib.request, "urlopen", side_effect=only_2604_repo_live), \
                    redirect_stdout(io.StringIO()):
                self.assertEqual(0, deploy_mod.main())

            runtime_text = (box.infra / "infra-runtime.conf").read_text(encoding="utf-8")
            self.assertIn("http_server=http://192.0.2.10/apps", runtime_text)
            self.assertIn("local_http_enabled=true", runtime_text)

            # 2. infra-setup.py --mgmt --install-apache --apply --yes runs cleanly on Ubuntu 26.04 (resolute):
            res, _calls = box.run(
                "--mgmt", "--defer-services", "--install-apache", "--skip-doca", "--apply", "--yes"
            )
            self.assertEqual(0, res.returncode, res.stderr + res.stdout)

            apps_2604 = box.http / "apps/ubuntu-26.04/amd64"
            self.assertTrue((apps_2604 / "Packages.gz").is_file())
            meta_lines = (apps_2604 / "repository.meta").read_text(encoding="utf-8").splitlines()
            self.assertIn("os_id=ubuntu", meta_lines)
            self.assertIn("os_version=26.04", meta_lines)
            self.assertIn("architecture=amd64", meta_lines)

            # 3. Installed Apache boundary contains Options -Indexes +ExecCGI on /usr/lib/cgi-bin and matches CLI sha256:
            boundary_conf = box.root / "etc/apache2/conf-enabled/http-ztp-public-boundary.conf"
            written_boundary = boundary_conf.read_text(encoding="utf-8")
            expected_boundary = boundary_mod.render_apache_public_boundary("/srv/http-ztp")
            self.assertEqual(expected_boundary, written_boundary)
            dir_blocks = _extract_directory_blocks(written_boundary)
            self.assertIn("Options -Indexes +ExecCGI", dir_blocks["/usr/lib/cgi-bin"])

            sha_cli = subprocess.run(
                [sys.executable, "-B", str(box.infra / "apache/boundary.py"), "--http-root", "/srv/http-ztp", "--sha256"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=15,
                check=True,
            )
            self.assertEqual(
                hashlib.sha256(written_boundary.encode("utf-8")).hexdigest(),
                sha_cli.stdout.strip(),
            )

            # Seed cached .deb stanzas so idempotent check-only rerun on Ubuntu 26.04 exits 0:
            stanzas = []
            for pkg in sorted(set(box.state["installed"]) | {"isc-dhcp-server"}):
                deb_name = f"{pkg}_1.0_amd64.deb"
                (apps_2604 / deb_name).write_bytes(b"deb")
                stanzas.append(f"Package: {pkg}\nFilename: ./{deb_name}\n")
            (apps_2604 / "Packages.gz").write_bytes(gzip.compress("\n".join(stanzas).encode("utf-8")))
            check_rerun, _ = box.run("--mgmt", "--defer-services", "--install-apache", "--skip-doca")
            self.assertEqual(0, check_rerun.returncode, check_rerun.stderr + check_rerun.stdout)

            # 4. check_infra.py classifies the Ubuntu 26.04 (resolute) host state as OK:
            pub_kv = check_mod.parse_key_values((box.infra / "infra-status").read_text(encoding="utf-8"))
            run_kv = check_mod.parse_key_values(
                (box.root / "var/lib/http-infra/run-info").read_text(encoding="utf-8")
            )
            probe_values = {f"public.{k}": v for k, v in pub_kv.items()}
            probe_values.update({f"run_info.{k}": v for k, v in run_kv.items()})
            probe_values.update({
                "system.os_id": "ubuntu",
                "system.os_version": "26.04",
                "system.os_codename": "resolute",
                "privileged.available": "true",
                "effective.dns": "192.0.2.53",
                "effective.ntp": "192.0.2.123",
                "effective.timezone": "Asia/Taipei",
                "packages.missing": "",
            })
            self.assertEqual(
                "http://192.0.2.10/apps/ubuntu-26.04/amd64",
                run_kv["http_server"],
            )
            self.assertEqual(("OK", []), check_mod.classify(probe_values))


if __name__ == "__main__":
    unittest.main()
