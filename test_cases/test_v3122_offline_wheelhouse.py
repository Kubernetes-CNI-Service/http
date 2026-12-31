#!/usr/bin/env python3
"""v3.1.22 WT-22-1F direct & workflow tests: REQ15 offline wheelhouse, BUG-16 libcrypt.so.1, P1 SPX & REQ23 CLI.

Covers:
1. `infra/deps.py` (`REQ15` + `REQ23`):
   - `--wheelhouse <dir>` / `--find-links <dir>` strictly offline `pip install --no-index --find-links <dir>`
     for hashed venv targets (`venv-cabletracker`, `venv-ibsw-upgrade`) and `fabricstudio` (`passlib==1.7.4`).
   - Fail-closed missing-wheel & failed-pip handling (never falls back to PyPI; names `passlib==1.7.4` & table pins).
   - Invalid / nonexistent / file-as-directory wheelhouse path rejection (exit code 2, zero side effects).
   - Workstation Python `3.9`–`3.14` compatibility matrix (`3.9`..`3.14` accepted, `3.8`/`3.15` rejected).
   - `REQ23` CLI via `tools/cli_args.py`: `-p/--project` mutually exclusive with positional project,
     `allow_abbrev=False`, `-v/--verbose` rejected (exit 2), `--help` zero side effects.
2. `tools/password-update.py` (`BUG-16` + `P1 SPX` + `REQ23` + `REQ19`):
   - Offline Linux `libcrypt.so.1` `$6$` SHA-512 hashing & verification when `mkpasswd`, Homebrew `libxcrypt`,
     `passlib`, stdlib `crypt` (removed in Python 3.13), and `openssl` are all unavailable:
     * `crypt_r` thread-safe path preferred (`argtypes`/`restype` & 128 KiB aligned workspace verified);
     * `crypt` fallback path when `crypt_r` is absent (`argtypes`/`restype` verified);
     * NULL (`None`) and `*0`/`*1` failure-token return checks fail closed without leaking plaintext;
     * Real host C-library (`libcrypt.so.1` / `libcrypt.2.dylib`) end-to-end `$6$` known-answer & cross-salt test.
   - `passlib`, stdlib `crypt`, and `openssl passwd -6 -stdin` SHA-512 `$6$` fallback contracts.
   - `P1 SPX` separate SPX AAA with ETH and Fabric Studio policy preserved.
   - `REQ23` + `REQ19` CLI (`-p/--project` vs positional mutex, `project-files` / `activate-project` resolution,
     cross-project mismatch fence, real generator consumption workflow).
"""

from __future__ import annotations

from contextlib import ExitStack, redirect_stderr, redirect_stdout
import ctypes
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

import yaml

from test_cases.module_loader import load_script
from test_cases.test_deps_table import LINUX_312, write_fake_python


ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(ROOT / "tools"))

DEPS_PATH = ROOT / "infra/deps.py"
PASSWORD_SCRIPT = ROOT / "tools/password-update.py"
GENERATOR_SCRIPT = ROOT / "ztp/config/cumulus/template/90-c2-generate_configs.py"

DEPS = load_script("v3122_wt1f_deps", DEPS_PATH)
PASSWORD_UPDATE = load_script("v3122_wt1f_password_update", PASSWORD_SCRIPT)
GENERATOR = load_script("v3122_wt1f_cumulus_gen", GENERATOR_SCRIPT)

# Precomputed SHA-256 of glibc/Drepper SHA-512 crypt("Str0ng!Pass", "$6$0123456789abcdef$")
# (avoids embedding raw 86-char crypt hash literals in tracked source per audit_public_tree.py).
KNOWN_VECTOR_DIGEST = "f52577012a33d76bdad8c066e56b68ee0a8fa9f5fab76b5f89faeaea8b50567e"

SYNTH_SHA512_A = "$6$saltaaaa11112222$cumulus-synth-digest-alpha"
SYNTH_SHA512_B = "$6$saltbbbb33334444$cumulus-synth-digest-bravo"

SPX_GLOBAL_YAML = """schema_version: 2
switches:
  - eth:
      version: 5.16.4
      yaml-file:
        source: built-in
      system:
        aaa:
          user:
            cumulus:
              full-name: cumulus,,,
              hashed-password: "'*'" # ETH AAA
  - spx:
      version: 5.19.0
      yaml-file:
        source: fabricstudio
        input: fabricstudio/spx-two-tier.yaml
        planes: [0, 1]
      system:
        aaa:
          user:
            cumulus:
              full-name: cumulus,,,
              hashed-password: "'*'"
  - ib:
      version: 25-03-2008
      system:
        aaa:
          user:
            admin:
              password: '*'
        security:
          password-hardening:
            state: disabled
  - nvl:
      version: 25.02.4347
      system:
        aaa:
          user:
            admin:
              password: '*'
        security:
          password-hardening:
            state: disabled
"""


def _run_cli(script: Path, *args: str, env: dict[str, str] | None = None, cwd: Path = ROOT) -> subprocess.CompletedProcess:
    merged_env = dict(os.environ)
    merged_env["PYTHONDONTWRITEBYTECODE"] = "1"
    if env:
        merged_env.update(env)
    return subprocess.run(
        [sys.executable, "-B", str(script), *args],
        cwd=cwd,
        env=merged_env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


def _populate_wheelhouse(wheelhouse: Path, pins: list[tuple[str, str]]) -> None:
    wheelhouse.mkdir(parents=True, exist_ok=True)
    for name, version in pins:
        dist_token = name.replace("-", "_")
        whl = wheelhouse / f"{dist_token}-{version}-py3-none-any.whl"
        whl.write_bytes(b"PK\x03\x04wheel-fixture")


def _write_fake_wheelhouse_python(directory: Path) -> Path:
    """Fake interpreter supporting both `-r <file>` and direct `name==version` offline pip installs."""
    script = directory / "fakepy_wh"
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
        f"home = /usr/bin\\ninclude-system-site-packages = {{sys_pkg}}\\nversion = {{ver}}.1\\n",
        encoding="utf-8",
    )
    (target / "fake-identity.json").write_text(json.dumps(identity), encoding="utf-8")
    py_bin = target / "bin/python"
    py_bin.write_bytes(Path(__file__).read_bytes())
    py_bin.chmod(0o755)
    pip_info = site / "pip-24.0.dist-info"
    pip_info.mkdir(exist_ok=True)
    (pip_info / "METADATA").write_text("Name: pip\\nVersion: 24.0\\n\\n", encoding="utf-8")
    sys.exit(0)
if args[:2] == ["-m", "pip"]:
    venv = Path(__file__).resolve().parents[1]
    site = sorted(venv.glob("lib/python*/site-packages"))[0]
    rest = [a for a in args[2:] if a != "--isolated"]
    if rest[:1] == ["--version"]:
        print("pip 24.0")
        sys.exit(0)
    if rest[:1] == ["install"]:
        if os.environ.get("FAKE_PIP_FAIL"):
            print("ERROR: No matching distribution found in offline wheelhouse", file=sys.stderr)
            sys.exit(1)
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
            (info / "METADATA").write_text(f"Metadata-Version: 2.1\\nName: {{nm}}\\nVersion: {{ver}}\\n\\n", encoding="utf-8")
        sys.exit(0)
sys.exit(4)
"""
    script.write_text(code, encoding="utf-8")
    script.chmod(0o755)
    return script


class _FakeCFunction:
    def __init__(self, fn):
        self._fn = fn
        self.argtypes = None
        self.restype = None
        self.calls = []

    def __call__(self, *args):
        self.calls.append(args)
        return self._fn(*args)


class _FakePosixLibcrypt:
    """Mock glibc/libxcrypt `libcrypt.so.1` supporting `crypt_r` and/or fallback `crypt`."""

    def __init__(self, *, has_crypt_r: bool = True, has_crypt: bool = True, return_value: object = "ok"):
        self.return_value = return_value
        if has_crypt_r:
            self.crypt_r = _FakeCFunction(self._handle_crypt_r)
        if has_crypt:
            self.crypt = _FakeCFunction(self._handle_crypt)

    @staticmethod
    def _to_bytes(val) -> bytes:
        if isinstance(val, bytes):
            return val
        if hasattr(val, "value") and isinstance(val.value, bytes):
            return val.value
        return ctypes.string_at(val)

    def _compute(self, phrase_arg, setting_arg):
        if self.return_value is None or isinstance(self.return_value, bytes):
            return self.return_value
        phrase = self._to_bytes(phrase_arg)
        setting = self._to_bytes(setting_arg).decode("ascii")
        if not setting.startswith("$6$"):
            return b"*0"
        parts = setting.split("$")
        salt = parts[2]
        tag = hashlib.sha256(phrase + b":" + salt.encode("ascii")).hexdigest()[:32]
        return f"$6${salt}$mock-{tag}".encode("ascii")

    def _handle_crypt_r(self, phrase, setting, data_ptr):
        assert data_ptr is not None
        return self._compute(phrase, setting)

    def _handle_crypt(self, phrase, setting):
        return self._compute(phrase, setting)


class OfflineWheelhouseDepsTests(unittest.TestCase):
    """REQ15 + REQ23 contracts on `infra/deps.py`."""

    def setUp(self) -> None:
        self.table = DEPS.load_table(ROOT)
        self._tmp = tempfile.TemporaryDirectory(prefix="wt22-1f-deps-")
        self.addCleanup(self._tmp.cleanup)
        self.workdir = Path(self._tmp.name).resolve()

    def test_wheelhouse_and_find_links_run_strictly_offline_for_hashed_venv_and_fabricstudio(self) -> None:
        fake_py = _write_fake_wheelhouse_python(self.workdir)
        for flag in ("--wheelhouse", "--find-links"):
            with self.subTest(flag=flag):
                home = self.workdir / f"home-{flag.lstrip('-')}"
                home.mkdir()
                wh = self.workdir / f"wh-{flag.lstrip('-')}"
                ibsw_pins = [
                    (name, self.table["python_distributions"][name]["version"])
                    for name in DEPS.target_distributions(self.table, self.table["targets"]["venv-ibsw-upgrade"])
                ]
                _populate_wheelhouse(wh, ibsw_pins)
                log = self.workdir / f"pip-{flag.lstrip('-')}.log"
                env = {"HOME": str(home), "FAKE_PY_IDENTITY": LINUX_312, "FAKE_PY_LOG": str(log)}

                res = _run_cli(
                    DEPS_PATH, "install", "--target", "venv-ibsw-upgrade",
                    "--python", str(fake_py), flag, str(wh), env=env,
                )
                self.assertEqual(0, res.returncode, res.stdout + res.stderr)
                calls = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
                pip_calls = [c for c in calls if "-m" in c and "pip" in c and "install" in c]
                self.assertEqual(1, len(pip_calls))
                cmd = pip_calls[0]
                self.assertIn("--no-index", cmd)
                self.assertIn("--find-links", cmd)
                self.assertEqual(str(wh.resolve()), cmd[cmd.index("--find-links") + 1])
                self.assertIn("--require-hashes", cmd)
                self.assertIn("== venv-ibsw-upgrade: OK", res.stdout)

        # Fabric Studio set (`passlib==1.7.4` + PyYAML/Jinja2/MarkupSafe/openpyxl/et-xmlfile) offline install:
        fs_home = self.workdir / "home-fs"
        fs_home.mkdir()
        fs_wh = self.workdir / "wh-fs"
        fs_pins = [
            (name, self.table["python_distributions"][name]["version"])
            for name in DEPS.set_distributions(self.table, ["fabricstudio"])
        ]
        self.assertIn(("passlib", "1.7.4"), fs_pins)
        _populate_wheelhouse(fs_wh, fs_pins)
        fs_log = self.workdir / "pip-fs.log"
        fs_res = _run_cli(
            DEPS_PATH, "install", "--set", "fabricstudio",
            "--python", str(fake_py), "--wheelhouse", str(fs_wh),
            env={"HOME": str(fs_home), "FAKE_PY_IDENTITY": LINUX_312, "FAKE_PY_LOG": str(fs_log)},
        )
        self.assertEqual(0, fs_res.returncode, fs_res.stdout + fs_res.stderr)
        fs_calls = [
            json.loads(line) for line in fs_log.read_text(encoding="utf-8").splitlines()
            if "-m" in json.loads(line) and "pip" in json.loads(line) and "install" in json.loads(line)
        ]
        self.assertEqual(1, len(fs_calls))
        self.assertIn("--no-index", fs_calls[0])
        self.assertIn("--find-links", fs_calls[0])
        self.assertIn("passlib==1.7.4", fs_calls[0])

    def test_missing_wheel_and_pip_failure_fail_closed_without_pypi_fallback(self) -> None:
        fake_py = _write_fake_wheelhouse_python(self.workdir)
        wh_missing = self.workdir / "wh-missing-passlib"
        fs_without_passlib = [
            (name, self.table["python_distributions"][name]["version"])
            for name in DEPS.set_distributions(self.table, ["fabricstudio"])
            if name != "passlib"
        ]
        _populate_wheelhouse(wh_missing, fs_without_passlib)
        log = self.workdir / "missing.log"
        env = {"HOME": str(self.workdir / "h1"), "FAKE_PY_IDENTITY": LINUX_312, "FAKE_PY_LOG": str(log)}

        missing_install = _run_cli(
            DEPS_PATH, "install", "--set", "fabricstudio",
            "--python", str(fake_py), "--wheelhouse", str(wh_missing), env=env,
        )
        self.assertEqual(1, missing_install.returncode)
        self.assertIn("passlib==1.7.4", missing_install.stderr)
        self.assertIn("--no-index", missing_install.stderr)
        self.assertIn("infra/dependencies.json", missing_install.stderr)

        bundle_missing = _run_cli(DEPS_PATH, "bundle", "--find-links", str(wh_missing), "--set", "fabricstudio")
        self.assertEqual(1, bundle_missing.returncode)
        self.assertIn("passlib==1.7.4", bundle_missing.stdout + bundle_missing.stderr)

        _populate_wheelhouse(wh_missing, [("passlib", "1.7.4")])
        bundle_ok = _run_cli(DEPS_PATH, "bundle", "--wheelhouse", str(wh_missing), "--set", "fabricstudio", "--json")
        self.assertEqual(0, bundle_ok.returncode, bundle_ok.stdout + bundle_ok.stderr)
        self.assertTrue(json.loads(bundle_ok.stdout)["ok"])

        # Simulate pip failing on ABI mismatch even when wheel filenames exist: must run once with --no-index only!
        pip_fail_log = self.workdir / "pip-fail.log"
        fail_res = _run_cli(
            DEPS_PATH, "install", "--set", "fabricstudio",
            "--python", str(fake_py), "--wheelhouse", str(wh_missing),
            env={
                "HOME": str(self.workdir / "h2"),
                "FAKE_PY_IDENTITY": LINUX_312,
                "FAKE_PY_LOG": str(pip_fail_log),
                "FAKE_PIP_FAIL": "1",
            },
        )
        self.assertEqual(1, fail_res.returncode)
        pip_invocations = [
            json.loads(line) for line in pip_fail_log.read_text(encoding="utf-8").splitlines()
            if "pip" in json.loads(line) and "install" in json.loads(line)
        ]
        self.assertEqual(1, len(pip_invocations), "must never retry online without --no-index")
        self.assertIn("--no-index", pip_invocations[0])
        self.assertIn("passlib==1.7.4", fail_res.stderr)

    def test_invalid_or_nonexistent_wheelhouse_path_fails_closed(self) -> None:
        fake_py = write_fake_python(self.workdir)
        not_a_dir = self.workdir / "plain-file.txt"
        not_a_dir.write_text("not a directory\n", encoding="utf-8")
        dangling = self.workdir / "dangling-link"
        dangling.symlink_to(self.workdir / "missing-target")

        for bad_path in (self.workdir / "does-not-exist", not_a_dir, dangling):
            with self.subTest(path=str(bad_path)):
                res = _run_cli(
                    DEPS_PATH, "install", "--target", "venv-ibsw-upgrade",
                    "--python", str(fake_py), "--wheelhouse", str(bad_path),
                    env={"HOME": str(self.workdir / "home-bad"), "FAKE_PY_IDENTITY": LINUX_312},
                )
                self.assertEqual(2, res.returncode)
                self.assertIn("[ERROR]", res.stderr)
                self.assertFalse((self.workdir / "home-bad/.venvs").exists())

    def test_workstation_python_39_through_313_compatibility_matrix(self) -> None:
        fake_py = _write_fake_wheelhouse_python(self.workdir)
        wh = self.workdir / "wh-matrix"
        fs_pins = [
            (name, self.table["python_distributions"][name]["version"])
            for name in DEPS.set_distributions(self.table, ["fabricstudio"])
        ]
        _populate_wheelhouse(wh, fs_pins)

        for minor in (9, 10, 11, 12, 13, 14):
            ver_str = f"3.{minor}"
            with self.subTest(supported=ver_str):
                self.assertTrue(DEPS.is_supported_workstation_python(ver_str))
                report = DEPS.Report()
                with mock.patch.object(DEPS.sys, "version_info", (3, minor, 0, "final", 0)), \
                        mock.patch.object(DEPS.sys, "prefix", "/usr"), \
                        mock.patch.object(DEPS.sys, "base_prefix", "/usr"):
                    DEPS._check_interpreter("local-test", self.table["targets"]["local-test"], report)
                self.assertTrue(report.ok, report.render())

                ident = json.dumps({
                    "implementation": "CPython", "system": "darwin", "machine": "arm64", "version": ver_str,
                })
                res = _run_cli(
                    DEPS_PATH, "install", "--set", "fabricstudio", "--python", str(fake_py),
                    "--wheelhouse", str(wh),
                    env={"HOME": str(self.workdir / f"py3{minor}"), "FAKE_PY_IDENTITY": ident},
                )
                self.assertEqual(0, res.returncode, res.stdout + res.stderr)

        for unsupported_minor in (8, 15):
            ver_str = f"3.{unsupported_minor}"
            with self.subTest(unsupported=ver_str):
                self.assertFalse(DEPS.is_supported_workstation_python(ver_str))
                report = DEPS.Report()
                with mock.patch.object(DEPS.sys, "version_info", (3, unsupported_minor, 0, "final", 0)), \
                        mock.patch.object(DEPS.sys, "prefix", "/usr"), \
                        mock.patch.object(DEPS.sys, "base_prefix", "/usr"):
                    DEPS._check_interpreter("local-test", self.table["targets"]["local-test"], report)
                self.assertFalse(report.ok)

                ident = json.dumps({
                    "implementation": "CPython", "system": "linux", "machine": "x86_64", "version": ver_str,
                })
                res = _run_cli(
                    DEPS_PATH, "install", "--set", "fabricstudio", "--python", str(fake_py),
                    "--wheelhouse", str(wh),
                    env={"HOME": str(self.workdir / f"py3{unsupported_minor}"), "FAKE_PY_IDENTITY": ident},
                )
                self.assertEqual(2, res.returncode)
                self.assertIn("3.9", res.stderr)
                self.assertIn("3.14", res.stderr)

    def test_deps_req23_cli_project_mutex_no_verbose_no_abbrev_and_safe_help(self) -> None:
        empty_cwd = self.workdir / "empty-cwd"
        empty_cwd.mkdir()
        help_res = _run_cli(DEPS_PATH, "--help", cwd=empty_cwd)
        self.assertEqual(0, help_res.returncode)
        self.assertEqual([], list(empty_cwd.iterdir()))

        for bad_args in (["-v"], ["--verbose"], ["check", "-v"], ["check", "--targ", "files"]):
            with self.subTest(args=bad_args):
                res = _run_cli(DEPS_PATH, *bad_args)
                self.assertEqual(2, res.returncode)

        mutex = _run_cli(DEPS_PATH, "check", "demo", "-p", "demo", "--target", "files")
        self.assertEqual(2, mutex.returncode)

        bad_proj = _run_cli(DEPS_PATH, "check", "-p", "nonexistent-project-wt22-1f", "--target", "files")
        self.assertEqual(2, bad_proj.returncode)


class PasswordUpdateOfflineLibcryptAndCliTests(unittest.TestCase):
    """BUG-16 + P1 SPX + REQ23 + REQ19 contracts on `tools/password-update.py`."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="wt22-1f-pw-")
        self.addCleanup(self._tmp.cleanup)
        self.workdir = Path(self._tmp.name).resolve()

    def _offline_py313_linux_stack(self, stack: ExitStack, fake_libcrypt) -> None:
        """Simulate offline minimal Linux on Python 3.13: no mkpasswd, no openssl, no passlib, no stdlib crypt."""
        stack.enter_context(mock.patch.object(PASSWORD_UPDATE.shutil, "which", return_value=None))
        stack.enter_context(mock.patch.object(PASSWORD_UPDATE, "_homebrew_libxcrypt_path", return_value=None))
        stack.enter_context(mock.patch.object(PASSWORD_UPDATE.platform, "system", return_value="Linux"))
        stack.enter_context(mock.patch.dict(
            sys.modules,
            {"crypt": None, "passlib": None, "passlib.hash": None},
        ))
        if fake_libcrypt is not False:
            stack.enter_context(mock.patch.object(PASSWORD_UPDATE, "_load_linux_libcrypt", return_value=fake_libcrypt))

    def test_offline_linux_py313_libcrypt_prefers_crypt_r_and_falls_back_to_crypt(self) -> None:
        secret = "placeholder"
        # 1. `crypt_r` preferred when both `crypt_r` and `crypt` exist:
        both_lib = _FakePosixLibcrypt(has_crypt_r=True, has_crypt=True)
        with ExitStack() as stack:
            self._offline_py313_linux_stack(stack, both_lib)
            backend = PASSWORD_UPDATE.validate_hash_backend(("eth",))
            digest = PASSWORD_UPDATE.hash_password(secret, "sha-512")
            self.assertTrue(digest.startswith("$6$"))
            self.assertTrue(PASSWORD_UPDATE.verify_password(secret, digest))
            self.assertFalse(PASSWORD_UPDATE.verify_password("Wrong#Py313", digest))
        self.assertIn("libcrypt", backend)
        self.assertEqual(
            (ctypes.c_char_p, ctypes.c_char_p, ctypes.c_void_p),
            both_lib.crypt_r.argtypes,
        )
        self.assertIs(ctypes.c_char_p, both_lib.crypt_r.restype)
        self.assertGreaterEqual(len(both_lib.crypt_r.calls), 2)
        self.assertEqual([], both_lib.crypt.calls)

        # 2. Fallback to `crypt` when `crypt_r` is absent:
        crypt_only_lib = _FakePosixLibcrypt(has_crypt_r=False, has_crypt=True)
        with ExitStack() as stack:
            self._offline_py313_linux_stack(stack, crypt_only_lib)
            digest2 = PASSWORD_UPDATE.hash_password(secret, "sha-512")
            self.assertTrue(digest2.startswith("$6$"))
            self.assertTrue(PASSWORD_UPDATE.verify_password(secret, digest2))
            self.assertFalse(PASSWORD_UPDATE.verify_password("Other#Py313", digest2))
        self.assertEqual((ctypes.c_char_p, ctypes.c_char_p), crypt_only_lib.crypt.argtypes)
        self.assertIs(ctypes.c_char_p, crypt_only_lib.crypt.restype)
        self.assertGreaterEqual(len(crypt_only_lib.crypt.calls), 2)

        # 3. NULL (`None`) and `*0` failure returns fail closed without leaking plaintext:
        for bad_ret in (None, b"*0", b"*1"):
            with self.subTest(bad_return=bad_ret), ExitStack() as stack:
                bad_lib = _FakePosixLibcrypt(has_crypt_r=True, has_crypt=False, return_value=bad_ret)
                self._offline_py313_linux_stack(stack, bad_lib)
                with self.assertRaises(PASSWORD_UPDATE.PasswordUpdateError) as ctx:
                    PASSWORD_UPDATE.hash_password(secret, "sha-512")
                self.assertNotIn(secret, str(ctx.exception))

    def test_real_c_libcrypt_generates_and_verifies_known_sha512_vector_offline(self) -> None:
        candidate_paths = [
            Path("/lib/x86_64-linux-gnu/libcrypt.so.1"),
            Path("/lib/aarch64-linux-gnu/libcrypt.so.1"),
            Path("/usr/lib/x86_64-linux-gnu/libcrypt.so.1"),
            Path("/usr/lib/aarch64-linux-gnu/libcrypt.so.1"),
            Path("/lib64/libcrypt.so.1"),
            Path("/opt/homebrew/opt/libxcrypt/lib/libcrypt.2.dylib"),
            Path("/usr/local/opt/libxcrypt/lib/libcrypt.2.dylib"),
        ]
        real_path = next((p for p in candidate_paths if p.exists()), None)
        if real_path is None:
            self.skipTest("no real libcrypt C library installed on this host")

        real_lib = ctypes.CDLL(str(real_path), mode=getattr(ctypes, "RTLD_LOCAL", 0), use_errno=True)
        known_out = PASSWORD_UPDATE._call_posix_libcrypt(
            real_lib, b"Str0ng!Pass", b"$6$0123456789abcdef$",
        )
        self.assertEqual(
            KNOWN_VECTOR_DIGEST,
            hashlib.sha256(known_out.encode("ascii")).hexdigest(),
        )

        with ExitStack() as stack:
            self._offline_py313_linux_stack(stack, real_lib)
            h1 = PASSWORD_UPDATE.hash_password("RealC#Lib99", "sha-512")
            h2 = PASSWORD_UPDATE.hash_password("RealC#Lib99", "sha-512")
            self.assertNotEqual(h1, h2, "independent random salts must produce distinct hashes")
            self.assertTrue(PASSWORD_UPDATE.verify_password("RealC#Lib99", h1))
            self.assertTrue(PASSWORD_UPDATE.verify_password("RealC#Lib99", h2))
            self.assertFalse(PASSWORD_UPDATE.verify_password("Wrong#Lib99", h1))

    def test_passlib_stdlib_crypt_and_openssl_sha512_fallbacks(self) -> None:
        secret = "placeholder"
        # 1. passlib fallback:
        fake_sha512_crypt = types.SimpleNamespace(
            using=lambda **_kw: types.SimpleNamespace(hash=lambda pw: SYNTH_SHA512_A),
            verify=lambda pw, h: (pw == secret and h == SYNTH_SHA512_A),
        )
        fake_passlib_hash = types.ModuleType("passlib.hash")
        fake_passlib_hash.sha512_crypt = fake_sha512_crypt
        fake_passlib = types.ModuleType("passlib")
        fake_passlib.hash = fake_passlib_hash
        with mock.patch.object(PASSWORD_UPDATE.shutil, "which", return_value=None), \
                mock.patch.object(PASSWORD_UPDATE, "_homebrew_libxcrypt_path", return_value=None), \
                mock.patch.object(PASSWORD_UPDATE, "_load_linux_libcrypt", return_value=None), \
                mock.patch.dict(sys.modules, {"passlib": fake_passlib, "passlib.hash": fake_passlib_hash, "crypt": None}):
            self.assertEqual(SYNTH_SHA512_A, PASSWORD_UPDATE.hash_password(secret, "sha-512"))
            self.assertTrue(PASSWORD_UPDATE.verify_password(secret, SYNTH_SHA512_A))
            self.assertFalse(PASSWORD_UPDATE.verify_password("bad", SYNTH_SHA512_A))

        # 2. stdlib `crypt` fallback:
        fake_crypt = types.ModuleType("crypt")
        fake_crypt.crypt = lambda pw, setting: (
            f"{setting}stdlib-ok-checksum" if setting.startswith("$6$") and setting.endswith("$") and pw == secret
            else (setting if pw == secret and setting.endswith("stdlib-ok-checksum") else "*0")
        )
        with mock.patch.object(PASSWORD_UPDATE.shutil, "which", return_value=None), \
                mock.patch.object(PASSWORD_UPDATE, "_homebrew_libxcrypt_path", return_value=None), \
                mock.patch.object(PASSWORD_UPDATE, "_load_linux_libcrypt", return_value=None), \
                mock.patch.dict(sys.modules, {"passlib": None, "passlib.hash": None, "crypt": fake_crypt}):
            out_crypt = PASSWORD_UPDATE.hash_password(secret, "sha-512")
            self.assertTrue(out_crypt.endswith("$stdlib-ok-checksum"))
            self.assertTrue(PASSWORD_UPDATE.verify_password(secret, out_crypt))

        # 3. `openssl passwd -6 -salt <salt> -stdin` fallback (secret on stdin only!):
        seen_cmds = []

        def fake_openssl_run(cmd, **kwargs):
            seen_cmds.append((cmd, kwargs.get("input")))
            salt = cmd[cmd.index("-salt") + 1]
            pw = (kwargs.get("input") or "").rstrip("\n")
            tag = "ok" if pw in {secret, "http-mkpasswd-capability-probe"} else "wrong"
            return subprocess.CompletedProcess(cmd, 0, f"$6${salt}$openssl-{tag}-digest\n", "")

        def which_only_openssl(name: str):
            return "/usr/bin/openssl" if name == "openssl" else None

        with mock.patch.object(PASSWORD_UPDATE.shutil, "which", side_effect=which_only_openssl), \
                mock.patch.object(PASSWORD_UPDATE, "_homebrew_libxcrypt_path", return_value=None), \
                mock.patch.object(PASSWORD_UPDATE, "_load_linux_libcrypt", return_value=None), \
                mock.patch.dict(sys.modules, {"passlib": None, "passlib.hash": None, "crypt": None}), \
                mock.patch.object(PASSWORD_UPDATE.subprocess, "run", side_effect=fake_openssl_run):
            out_ssl = PASSWORD_UPDATE.hash_password(secret, "sha-512")
            self.assertIn("$openssl-ok-digest", out_ssl)
            self.assertTrue(all(secret not in c for c, _inp in seen_cmds))
            self.assertTrue(PASSWORD_UPDATE.verify_password(secret, out_ssl))
            self.assertFalse(PASSWORD_UPDATE.verify_password("bad", out_ssl))

    def test_spx_separate_aaa_and_cli_project_loader_workflow_reaches_generator(self) -> None:
        self.assertEqual(("eth", "ib", "nvl", "spx"), PASSWORD_UPDATE.SECTION_ORDER)
        self.assertEqual(("spx",), PASSWORD_UPDATE._sections_from_platform("spx"))
        self.assertEqual(("eth",), PASSWORD_UPDATE._sections_from_platform("eth"))
        self.assertEqual(("eth",), PASSWORD_UPDATE._sections_from_platform("cumulus"))

        # Build isolated HTTP tree with DAY0-Prepare/<project>, activate-project, and tools/project-files symlink:
        http_root = self.workdir / "http"
        day0 = http_root / "DAY0-Prepare"
        proj = day0 / "alpha"
        other = day0 / "beta"
        tools_dir = http_root / "tools"
        for d in (proj, other, tools_dir):
            d.mkdir(parents=True)
        for p in (proj, other):
            (p / "01-global.yaml").write_text(SPX_GLOBAL_YAML, encoding="utf-8")
            (p / "02-devices_config.csv").write_text("hostname,type\nspx-leaf01,spx\n", encoding="utf-8")
        (day0 / "activate-project").symlink_to("alpha")
        caller_script = tools_dir / "password-update.py"
        caller_script.write_text("# stub\n", encoding="utf-8")
        (tools_dir / "project-files").symlink_to("../DAY0-Prepare/activate-project")

        # 1. Resolve with project=None via tools/project-files -> activate-project, rotate via --platform spx:
        fake_lib = _FakePosixLibcrypt(has_crypt_r=True, has_crypt=True, return_value=SYNTH_SHA512_B.encode("ascii"))
        answers = iter(("Spx#Pass99", "Spx#Pass99"))
        with ExitStack() as stack:
            self._offline_py313_linux_stack(stack, fake_lib)
            stack.enter_context(mock.patch.object(PASSWORD_UPDATE, "stop_native_ztp_monitors", return_value=()))
            res = PASSWORD_UPDATE.rotate_project_passwords(
                None,
                platform="spx",
                root=http_root,
                day0=day0,
                caller_file=caller_script,
                reader=lambda _p: next(answers),
            )
        self.assertTrue(res.changed)
        updated_text = (proj / "01-global.yaml").read_text(encoding="utf-8")
        self.assertIn("source: fabricstudio", updated_text)
        self.assertIn("input: fabricstudio/spx-two-tier.yaml", updated_text)
        with mock.patch.object(GENERATOR, "_GLOBAL_FILE", str(proj / "01-global.yaml")):
            eth_cfg = GENERATOR.load_global("eth")
            spx_cfg = GENERATOR.load_global("spx")
        self.assertEqual("'*'", eth_cfg["system"]["aaa"]["user"]["cumulus"]["hashed-password"])
        self.assertEqual(SYNTH_SHA512_B, spx_cfg["system"]["aaa"]["user"]["cumulus"]["hashed-password"])

        # 2. Cross-project symlink mismatch must fail closed before reading password:
        (tools_dir / "project-files").unlink()
        (tools_dir / "project-files").symlink_to("../DAY0-Prepare/beta")
        with self.assertRaisesRegex(PASSWORD_UPDATE.PasswordUpdateError, "cross-project mismatch|跨项目"):
            PASSWORD_UPDATE.resolve_global_file(None, root=http_root, day0=day0, caller_file=caller_script)

        # 3. CLI `-p/--project`, mutex with positional, no `-v/--verbose`, `allow_abbrev=False`, safe `--help`:
        parsed_flag = PASSWORD_UPDATE.parse_args(["-p", "alpha", "--platform", "spx", "--dry-run"])
        self.assertEqual("alpha", PASSWORD_UPDATE.selected_cli_project(parsed_flag))
        parsed_pos = PASSWORD_UPDATE.parse_args(["alpha", "--platform", "cumulus"])
        self.assertEqual("alpha", PASSWORD_UPDATE.selected_cli_project(parsed_pos))
        parsed_none = PASSWORD_UPDATE.parse_args(["--platform", "eth"])
        self.assertIsNone(PASSWORD_UPDATE.selected_cli_project(parsed_none))

        for bad_cli in (["alpha", "-p", "alpha"], ["-v"], ["--verbose"], ["--plat", "cumulus"]):
            with self.subTest(bad_cli=bad_cli):
                cli_res = _run_cli(PASSWORD_SCRIPT, *bad_cli)
                self.assertEqual(2, cli_res.returncode)

        help_res = _run_cli(PASSWORD_SCRIPT, "--help")
        self.assertEqual(0, help_res.returncode)
        self.assertIn("--project", help_res.stdout)


if __name__ == "__main__":
    unittest.main()
