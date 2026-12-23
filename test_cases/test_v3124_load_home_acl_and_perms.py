#!/usr/bin/env python3
"""v3.1.24 lane WT-24-1B direct and workflow tests for DAY0-Prepare/11-load.py.

Covers:
1. Ubuntu 26.04 (`resolute`) shared-artifact receipt admission, Python 3.14 support,
   and `--scope` CLI synonym on `--deployment-scope` (`#2, #3`).
2. Management-server `select_p2p` reuse of an existing valid in-project `p2p.xlsx`
   symlink (`project_p2p_user_link` / `project_p2p_root_link`) when multiple P2P
   candidates exist without `03-selected-p2p.json`, while still failing closed when
   `p2p.xlsx` symlink is absent (`#3`).
3. `/home/<operator>/http` deployment support in `require_http_project_source_access`:
   operator-owned interior code-tree directories under `identity.action == "represent"`
   plus exterior `/home/<operator>` `0750` + `u:www-data:x` POSIX.1e access ACL
   qualification (`#4`).
4. Sealed generation readability (`generations/<id>` and `inputs` `0755`, never `0700`),
   root-representing-operator handover of `99-output-backup` (`0700`) and
   `.load-inventory-*` (`0700` dir, `0600` file), and `99-output-ztp/active-scope.json`
   (`0644`) publication (`#6, #28, #17`).
5. Initial `monitor/monitor.html` generation on a real management-server commit when
   `http` is enabled even with `dhcp-server: disabled` and `ztp: disabled` (`#5`).
"""

from __future__ import annotations

import base64
from contextlib import ExitStack, contextmanager, redirect_stderr, redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import pwd
import shutil
import stat
import struct
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock
import zipfile

import openpyxl
import yaml

ROOT = Path(__file__).resolve().parents[1]
for _entry in (str(ROOT), str(ROOT / "tools"), str(ROOT / "ztp/tools")):
    if _entry not in sys.path:
        sys.path.insert(0, _entry)

from test_cases import test_load_collection_worker_contract as M3  # noqa: E402
from test_cases import test_load_operator_contract as L57  # noqa: E402
from test_cases import test_load_permission_repair_contract as W6  # noqa: E402
from test_cases.module_loader import load_script  # noqa: E402
from tools import project_contract  # noqa: E402


LOAD = W6.LOAD
ME = pwd.getpwuid(os.geteuid())
OP_UID = ME.pw_uid + 11
OP_GID = os.getegid() + 13
WWW_DATA_UID = 33
WWW_DATA_GID = 33
STRANGER_UID = ME.pw_uid + 99


def _owned_temp_root() -> Path:
    base = Path(os.environ.get("HTTP_TEST_OWNED_ROOT") or tempfile.gettempdir()).resolve()
    base.mkdir(parents=True, mode=0o700, exist_ok=True)
    return base


def _public_key_bytes(seed: int, comment: str = "op@example.invalid") -> bytes:
    def _chunk(raw: bytes) -> bytes:
        return struct.pack(">I", len(raw)) + raw

    blob = _chunk(b"ssh-ed25519") + _chunk(bytes([seed]) * 32)
    return ("ssh-ed25519 " + base64.b64encode(blob).decode("ascii") + f" {comment}\n").encode("ascii")


def _minimal_xlsx(path: Path, *, mtime_ns: int = 1_700_000_000_000_000_000) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("xl/workbook.xml", "<workbook/>")
    os.utime(path, ns=(mtime_ns, mtime_ns))
    return path


def _posix_acl_bytes(entries: list[tuple[int, int, int]], *, version: int = 2) -> bytes:
    """Encode a Linux kernel `system.posix_acl_access` xattr value independently."""
    buf = [struct.pack("<I", version)]
    for tag, perm, entry_id in entries:
        buf.append(struct.pack("<HHI", tag, perm, entry_id))
    return b"".join(buf)


ACL_USER_OBJ = 0x01
ACL_USER = 0x02
ACL_GROUP_OBJ = 0x04
ACL_GROUP = 0x08
ACL_MASK = 0x10
ACL_OTHER = 0x20
ACL_UNDEFINED_ID = 0xFFFFFFFF


class ScopeAliasPlatformAndP2PSymlinkTests(unittest.TestCase):
    """Tasks 1A–1C: Ubuntu 26.04 + Python 3.14, `--scope` synonym, and `select_p2p` symlink reuse."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir=_owned_temp_root(), prefix="wt24-1b-p2p-")
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name).resolve()

    def test_python_314_and_ubuntu_2604_shared_artifact_receipt_admitted(self) -> None:
        status_314 = LOAD.macos_client_requirement_status(
            python_version=(3, 14, 0),
            command_resolver=lambda _cmd: "/usr/bin/true",
            module_resolver=lambda _mod: object(),
            regular_file=lambda _p: True,
        )
        self.assertTrue(status_314.python_supported)
        self.assertEqual("3.14.0", status_314.python_version)

        base_inputs = {
            "01-global.yaml": {"sha256": "1" * 64, "size": 128},
            "02-devices_config.csv": {"sha256": "2" * 64, "size": 256},
        }
        for arch in ("amd64", "arm64"):
            platform_tag = f"ubuntu-26.04/{arch}"
            receipt = {
                "schema_version": 1,
                "artifact_type": "http-ztp-shared-artifact-receipt",
                "archive_sha256": "e" * 64,
                "metadata_sha256": "f" * 64,
                "project": "demo",
                "selection": {
                    "deployment_scope": "prod",
                    "switch_scope": "all",
                    "upgrade_policy": "enabled",
                    "mini": False,
                    "mini_input": None,
                    "inputs": dict(base_inputs),
                },
                "artifacts": [
                    {
                        "kind": "apps",
                        "platform": platform_tag,
                        "target": f"apps/{platform_tag}/Packages.gz",
                        "sha256": "a" * 64,
                        "size": 512,
                        "consumers": [],
                    }
                ],
            }
            validated = LOAD._parse_shared_artifact_receipt(json.dumps(receipt).encode("ascii"))
            self.assertEqual(platform_tag, validated["artifacts"][0]["platform"])

        bad_receipt = {
            "schema_version": 1,
            "artifact_type": "http-ztp-shared-artifact-receipt",
            "archive_sha256": "e" * 64,
            "metadata_sha256": "f" * 64,
            "project": "demo",
            "selection": {
                "deployment_scope": "prod",
                "switch_scope": "all",
                "upgrade_policy": "enabled",
                "mini": False,
                "mini_input": None,
                "inputs": dict(base_inputs),
            },
            "artifacts": [
                {
                    "kind": "apps",
                    "platform": "ubuntu-25.10/amd64",
                    "target": "apps/ubuntu-25.10/amd64/Packages.gz",
                    "sha256": "b" * 64,
                    "size": 512,
                    "consumers": [],
                }
            ],
        }
        with self.assertRaisesRegex(LOAD.LoadError, "apps artifact"):
            LOAD._parse_shared_artifact_receipt(json.dumps(bad_receipt).encode("ascii"))

    def test_scope_cli_synonym_matches_deployment_scope_and_preserves_mutex(self) -> None:
        for argv, expected in (
            (["demo", "--scope", "prod"], "prod"),
            (["demo", "--scope=prod"], "prod"),
            (["demo", "--scope", "air"], "air"),
            (["demo", "--scope=air"], "air"),
            (["demo", "--scope", "all"], "all"),
            (["demo", "--scope=all"], "all"),
            (["demo", "--deployment-scope", "prod"], "prod"),
            (["demo", "--deployment-scope=air"], "air"),
            (["demo", "--prod"], "prod"),
            (["demo", "--air"], "air"),
            (["demo"], "all"),
        ):
            with self.subTest(argv=argv):
                parsed = LOAD.parse_args(argv)
                self.assertEqual(expected, parsed.deployment_scope)
                self.assertEqual(expected, LOAD.validate_deployment_scope_options(parsed))

        for bad_argv in (
            ["demo", "--scope", "prod", "--air"],
            ["demo", "--scope=air", "--prod"],
            ["demo", "--scope", "invalid"],
        ):
            with self.subTest(bad_argv=bad_argv), redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as caught:
                    LOAD.parse_args(bad_argv)
                self.assertEqual(2, caught.exception.code)

        parsed_conflict = LOAD.parse_args(["demo", "--scope", "prod", "--mini"])
        with self.assertRaisesRegex(LOAD.LoadError, "--mini"):
            LOAD.validate_deployment_scope_options(parsed_conflict)

    def test_management_server_select_p2p_reuses_existing_valid_symlink_and_fails_without_it(self) -> None:
        project = self.base / "proj-root-link"
        project.mkdir()
        older = _minimal_xlsx(project / "Fabric P2P_v1.0.xlsx", mtime_ns=1_600_000_000_000_000_000)
        _minimal_xlsx(project / "Fabric P2P_v2.0.xlsx", mtime_ns=1_800_000_000_000_000_000)

        # Without p2p.xlsx symlink and without receipt -> still fails closed!
        with self.assertRaisesRegex(LOAD.LoadError, "管理服务器存在多个 P2P 候选且缺少本次传输收据"):
            LOAD.select_p2p(project, management_server=True)

        # With valid root symlink p2p.xlsx -> Fabric P2P_v1.0.xlsx -> returns linked workbook directly!
        (project / "p2p.xlsx").symlink_to(older.name)
        choice: dict[str, object] = {}
        selected = LOAD.select_p2p(project, management_server=True, receipt_choice=choice)
        self.assertEqual(older, selected)
        self.assertEqual({"value": older.name, "source": "auto_resolved"}, choice)

        # With valid user symlink p2p.xlsx -> p2p/Nested P2P_v1.0.xlsx -> returns nested workbook directly!
        project_nested = self.base / "proj-user-link"
        (project_nested / "p2p").mkdir(parents=True)
        _minimal_xlsx(project_nested / "Fabric P2P_v9.0.xlsx")
        nested_book = _minimal_xlsx(project_nested / "p2p/Nested P2P_v1.0.xlsx")
        (project_nested / "p2p.xlsx").symlink_to("p2p/Nested P2P_v1.0.xlsx")
        choice_nested: dict[str, object] = {}
        selected_nested = LOAD.select_p2p(
            project_nested, management_server=True, receipt_choice=choice_nested,
        )
        self.assertEqual(nested_book, selected_nested)
        self.assertEqual({"value": "p2p/Nested P2P_v1.0.xlsx", "source": "auto_resolved"}, choice_nested)

        # Dangling p2p.xlsx with multiple candidates -> still fails closed!
        (project / "p2p.xlsx").unlink()
        (project / "p2p.xlsx").symlink_to("missing.xlsx")
        with self.assertRaisesRegex(LOAD.LoadError, "管理服务器存在多个 P2P 候选且缺少本次传输收据"):
            LOAD.select_p2p(project, management_server=True)

        # Escaping symlink p2p.xlsx -> ../outside.xlsx -> fails closed!
        outside = _minimal_xlsx(self.base / "outside.xlsx")
        (project / "p2p.xlsx").unlink()
        (project / "p2p.xlsx").symlink_to(f"../{outside.name}")
        with self.assertRaises(LOAD.LoadError):
            LOAD.select_p2p(project, management_server=True)


class HomeOperatorAclSourceAccessTests(unittest.TestCase):
    """Task 2: `/home/<operator>/http` operator-owned tree + `0750` `u:www-data:x` ACL admission."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir=_owned_temp_root(), prefix="wt24-1b-acl-")
        self.addCleanup(self._tmp.cleanup)
        self.sandbox = Path(self._tmp.name).resolve()
        self.fake_home_parent = self.sandbox / "home"
        self.operator_home = self.fake_home_parent / "opuser"
        self.http_root = self.operator_home / "http"
        self.project = self.http_root / "DAY0-Prepare/demo"
        self.ztp_dir = self.http_root / "ztp"
        for directory in (
            self.fake_home_parent,
            self.operator_home,
            self.http_root,
            self.http_root / "DAY0-Prepare",
            self.project,
            self.ztp_dir,
            self.ztp_dir / "config",
            self.ztp_dir / "config/publickey",
            self.http_root / "infiniband",
            self.http_root / "infiniband/publickey",
            self.http_root / "image",
        ):
            directory.mkdir(parents=True, exist_ok=True)
            directory.chmod(0o755)
        self.operator_home.chmod(0o750)
        for key_name, seed in (("laptop.pub", 31), ("mgmt-server.pub", 32)):
            leaf = self.project / key_name
            leaf.write_bytes(_public_key_bytes(seed))
            leaf.chmod(0o644)
        self.operator_pw = L57.passwd_entry("opuser", OP_UID, OP_GID, self.operator_home)
        self.www_pw = L57.passwd_entry("www-data", WWW_DATA_UID, WWW_DATA_GID, "/var/www")
        self.identity = L57.represent(self.project, self.operator_pw, owner_uid=OP_UID)

    @contextmanager
    def _modelled_root_and_home(
        self,
        *,
        home_acl: bytes | None,
        interior_owners: dict[Path, tuple[int, int]] | None = None,
        home_owner: tuple[int, int] = (OP_UID, OP_GID),
        extra_xattrs: dict[Path, bytes] | None = None,
    ):
        """Model `sudo` (`euid=0, egid=0`), `/home/opuser` (`0750`), and POSIX ACL xattrs without root."""
        real_lstat, real_fstat, real_open, real_close = os.lstat, os.fstat, os.open, os.close
        fd_paths: dict[int, Path] = {}
        exterior_roots = frozenset(self.operator_home.parents)

        def owner_mode_for(path: Path, raw_meta):
            fields = {k: getattr(raw_meta, k) for k in dir(raw_meta) if k.startswith("st_")}
            if interior_owners and path in interior_owners:
                uid, gid = interior_owners[path]
                fields.update(st_uid=uid, st_gid=gid)
            elif path == self.operator_home:
                fields.update(st_uid=home_owner[0], st_gid=home_owner[1])
            elif path in exterior_roots:
                fields.update(st_mode=stat.S_IFDIR | 0o755, st_uid=0, st_gid=0)
            elif path == self.http_root or path.is_relative_to(self.http_root):
                fields.update(st_uid=OP_UID, st_gid=OP_GID)
            return SimpleNamespace(**fields)

        def lstat_fn(path, *args, **kwargs):
            p = Path(path)
            return owner_mode_for(p, real_lstat(path, *args, **kwargs))

        def open_fn(path, *args, **kwargs):
            fd = real_open(path, *args, **kwargs)
            fd_paths[fd] = Path(path)
            return fd

        def close_fn(fd):
            fd_paths.pop(fd, None)
            return real_close(fd)

        def fstat_fn(fd):
            raw = real_fstat(fd)
            p = fd_paths.get(fd)
            return raw if p is None else owner_mode_for(p, raw)

        acl_map: dict[Path, bytes] = {}
        if home_acl is not None:
            acl_map[self.operator_home] = home_acl
        if extra_xattrs:
            acl_map.update(extra_xattrs)

        def listxattr_fn(path, **_kwargs):
            p = Path(path)
            return ["system.posix_acl_access"] if p in acl_map else []

        def getxattr_fn(path, attr, **_kwargs):
            p = Path(path)
            if attr == "system.posix_acl_access" and p in acl_map:
                return acl_map[p]
            raise OSError(61, "No data available")

        ns = SimpleNamespace(**{name: getattr(os, name) for name in dir(os)})
        ns.geteuid = lambda: 0
        ns.getegid = lambda: 0
        ns.lstat = lstat_fn
        ns.open = open_fn
        ns.close = close_fn
        ns.fstat = fstat_fn
        ns.listxattr = listxattr_fn
        ns.getxattr = getxattr_fn
        for mutator in ("chmod", "fchmod", "lchmod", "chown", "fchown", "lchown"):
            setattr(ns, mutator, mock.Mock(side_effect=AssertionError(f"gate must stay read-only ({mutator})")))

        real_getpwnam = pwd.getpwnam

        def fake_getpwnam(name: str):
            if name == "www-data":
                return self.www_pw
            if name == "opuser":
                return self.operator_pw
            return real_getpwnam(name)

        with mock.patch.object(LOAD, "os", ns), mock.patch.object(LOAD.pwd, "getpwnam", side_effect=fake_getpwnam):
            yield ns

    def test_operator_owned_http_tree_under_0750_home_with_www_data_x_acl_is_admitted(self) -> None:
        valid_www_acl = _posix_acl_bytes([
            (ACL_USER_OBJ, 0o7, ACL_UNDEFINED_ID),
            (ACL_USER, 0o1, WWW_DATA_UID),
            (ACL_GROUP_OBJ, 0o5, ACL_UNDEFINED_ID),
            (ACL_MASK, 0o5, ACL_UNDEFINED_ID),
            (ACL_OTHER, 0o0, ACL_UNDEFINED_ID),
        ])
        with self._modelled_root_and_home(home_acl=valid_www_acl) as ns:
            LOAD.require_http_project_source_access(
                self.project, http_root=self.http_root, ztp_dir=self.ztp_dir, identity=self.identity,
            )
            for mutator in ("chmod", "fchmod", "lchmod", "chown", "fchown", "lchown"):
                getattr(ns, mutator).assert_not_called()

        # Also admit mixed root-owned `image/` (0:0) inside operator-owned `/home/opuser/http`!
        with self._modelled_root_and_home(
            home_acl=valid_www_acl,
            interior_owners={self.http_root / "image": (0, 0)},
        ):
            LOAD.require_http_project_source_access(
                self.project, http_root=self.http_root, ztp_dir=self.ztp_dir, identity=self.identity,
            )

    def test_untraversable_0700_or_0750_home_without_valid_www_data_x_acl_fails_closed(self) -> None:
        # 1) 0750 without ACL -> fail closed
        with self._modelled_root_and_home(home_acl=None):
            with self.assertRaisesRegex(LOAD.LoadError, "not traversable"):
                LOAD.require_http_project_source_access(
                    self.project, http_root=self.http_root, ztp_dir=self.ztp_dir, identity=self.identity,
                )

        # 2) 0700 without ACL -> fail closed
        self.operator_home.chmod(0o700)
        with self._modelled_root_and_home(home_acl=None):
            with self.assertRaisesRegex(LOAD.LoadError, "not traversable"):
                LOAD.require_http_project_source_access(
                    self.project, http_root=self.http_root, ztp_dir=self.ztp_dir, identity=self.identity,
                )
        self.operator_home.chmod(0o750)

        # 3) 0750 with ACL for wrong user (STRANGER_UID instead of www-data) -> fail closed
        wrong_user_acl = _posix_acl_bytes([
            (ACL_USER_OBJ, 0o7, ACL_UNDEFINED_ID),
            (ACL_USER, 0o1, STRANGER_UID),
            (ACL_GROUP_OBJ, 0o5, ACL_UNDEFINED_ID),
            (ACL_MASK, 0o5, ACL_UNDEFINED_ID),
            (ACL_OTHER, 0o0, ACL_UNDEFINED_ID),
        ])
        with self._modelled_root_and_home(home_acl=wrong_user_acl):
            with self.assertRaisesRegex(LOAD.LoadError, "not traversable|ACL"):
                LOAD.require_http_project_source_access(
                    self.project, http_root=self.http_root, ztp_dir=self.ztp_dir, identity=self.identity,
                )

        # 4) 0750 with u:www-data:r-- (no execute) -> fail closed
        read_only_acl = _posix_acl_bytes([
            (ACL_USER_OBJ, 0o7, ACL_UNDEFINED_ID),
            (ACL_USER, 0o4, WWW_DATA_UID),
            (ACL_GROUP_OBJ, 0o5, ACL_UNDEFINED_ID),
            (ACL_MASK, 0o5, ACL_UNDEFINED_ID),
            (ACL_OTHER, 0o0, ACL_UNDEFINED_ID),
        ])
        with self._modelled_root_and_home(home_acl=read_only_acl):
            with self.assertRaisesRegex(LOAD.LoadError, "not traversable|ACL"):
                LOAD.require_http_project_source_access(
                    self.project, http_root=self.http_root, ztp_dir=self.ztp_dir, identity=self.identity,
                )

        # 5) 0750 with mask::r-- masking out www-data execute -> fail closed
        masked_out_acl = _posix_acl_bytes([
            (ACL_USER_OBJ, 0o7, ACL_UNDEFINED_ID),
            (ACL_USER, 0o1, WWW_DATA_UID),
            (ACL_GROUP_OBJ, 0o4, ACL_UNDEFINED_ID),
            (ACL_MASK, 0o4, ACL_UNDEFINED_ID),
            (ACL_OTHER, 0o0, ACL_UNDEFINED_ID),
        ])
        with self._modelled_root_and_home(home_acl=masked_out_acl):
            with self.assertRaisesRegex(LOAD.LoadError, "not traversable|ACL"):
                LOAD.require_http_project_source_access(
                    self.project, http_root=self.http_root, ztp_dir=self.ztp_dir, identity=self.identity,
                )

        # 6) 0750 with writable ACL entry (u:www-data:wx, mask::rwx) -> fail closed
        writable_acl = _posix_acl_bytes([
            (ACL_USER_OBJ, 0o7, ACL_UNDEFINED_ID),
            (ACL_USER, 0o3, WWW_DATA_UID),
            (ACL_GROUP_OBJ, 0o5, ACL_UNDEFINED_ID),
            (ACL_MASK, 0o7, ACL_UNDEFINED_ID),
            (ACL_OTHER, 0o0, ACL_UNDEFINED_ID),
        ])
        with self._modelled_root_and_home(home_acl=writable_acl):
            with self.assertRaisesRegex(LOAD.LoadError, "not traversable|ACL|writable"):
                LOAD.require_http_project_source_access(
                    self.project, http_root=self.http_root, ztp_dir=self.ztp_dir, identity=self.identity,
                )

        # 7) Foreign owner on interior ztp/ directory or on exterior /home/opuser -> fail closed
        valid_www_acl = _posix_acl_bytes([
            (ACL_USER_OBJ, 0o7, ACL_UNDEFINED_ID),
            (ACL_USER, 0o1, WWW_DATA_UID),
            (ACL_GROUP_OBJ, 0o5, ACL_UNDEFINED_ID),
            (ACL_MASK, 0o5, ACL_UNDEFINED_ID),
            (ACL_OTHER, 0o0, ACL_UNDEFINED_ID),
        ])
        with self._modelled_root_and_home(
            home_acl=valid_www_acl,
            interior_owners={self.ztp_dir: (STRANGER_UID, OP_GID)},
        ):
            with self.assertRaisesRegex(LOAD.LoadError, "foreign owner"):
                LOAD.require_http_project_source_access(
                    self.project, http_root=self.http_root, ztp_dir=self.ztp_dir, identity=self.identity,
                )

        with self._modelled_root_and_home(
            home_acl=valid_www_acl,
            home_owner=(STRANGER_UID, OP_GID),
        ):
            with self.assertRaisesRegex(LOAD.LoadError, "foreign owner"):
                LOAD.require_http_project_source_access(
                    self.project, http_root=self.http_root, ztp_dir=self.ztp_dir, identity=self.identity,
                )

        # 8) Interior ACL on project directory -> still fails closed!
        with self._modelled_root_and_home(
            home_acl=valid_www_acl,
            extra_xattrs={self.project: valid_www_acl},
        ):
            with self.assertRaisesRegex(LOAD.LoadError, "ACL requires an explicit"):
                LOAD.require_http_project_source_access(
                    self.project, http_root=self.http_root, ztp_dir=self.ztp_dir, identity=self.identity,
                )


class GenerationPermsHandoverAndMonitorHtmlWorkflowTests(M3.SystemdLoadMainFixture, unittest.TestCase):
    """Tasks 3 & 4: `generations/<id>` `0755`, `.load-inventory-*` & `99-output-backup` handover, `active-scope.json`, and initial `monitor.html`."""

    load_module = LOAD

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir=_owned_temp_root(), prefix="wt24-1b-gen-")
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name).resolve()

    def _seed_committed_v2_project(self, project: Path, *, deployment_scope: str = "prod") -> tuple[Path, Path]:
        project.mkdir(parents=True, exist_ok=True)
        project.chmod(0o755)
        gdoc = yaml.safe_load((ROOT / "DAY0-Prepare/template/01-global.yaml").read_text(encoding="utf-8"))
        gdoc["common"]["mgmt"]["dhcp-server"]["status"] = "disabled"
        gdoc["common"]["mgmt"]["ztp"]["status"] = "disabled"
        gdoc["common"]["mgmt"]["http"]["address"] = "192.0.2.200"
        for entry in gdoc["switches"]:
            if "eth" in entry:
                entry["eth"]["version"] = "5.18.1"
                entry["eth"]["system"]["aaa"]["user"]["cumulus"]["hashed-password"] = "$6$wt24$safe-eth"
                entry["eth"].pop("vrl", None)
            elif "ib" in entry:
                entry["ib"]["system"]["aaa"]["user"]["admin"]["password"] = "$6$wt24$safe-ib"
            elif "nvl" in entry:
                entry["nvl"]["system"]["aaa"]["user"]["admin"]["password"] = "$6$wt24$safe-nvl"
        (project / "01-global.yaml").write_text(yaml.safe_dump(gdoc, sort_keys=False), encoding="utf-8")
        (project / "01-global.yaml").chmod(0o644)

        csv_text = (
            (ROOT / "DAY0-Prepare/template/02-devices_config.csv").read_text(encoding="utf-8").splitlines()[0]
            + "\nib-leaf-01,ib,NA,192.0.2.21,24,192.0.2.1,02:00:00:00:01:21"
            + ",NA" * 34
            + "\n"
        )
        # Ensure exact column count matching header:
        hdr_cols = (ROOT / "DAY0-Prepare/template/02-devices_config.csv").read_text(encoding="utf-8").splitlines()[0].split(",")
        row_vals = ["NA"] * len(hdr_cols)
        row_vals[hdr_cols.index("hostname")] = "ib-leaf-01"
        row_vals[hdr_cols.index("type")] = "ib"
        row_vals[hdr_cols.index("eth0_ip")] = "192.0.2.21"
        row_vals[hdr_cols.index("eth0_ip") + 1] = "24"
        row_vals[hdr_cols.index("eth0_gw")] = "192.0.2.1"
        row_vals[hdr_cols.index("eth0_mac")] = "02:00:00:00:01:21"
        if "vrl" in hdr_cols:
            row_vals[hdr_cols.index("vrl")] = "false"
        if "config_method" in hdr_cols:
            row_vals[hdr_cols.index("config_method")] = ""
        if "sn" in hdr_cols:
            row_vals[hdr_cols.index("sn")] = ""
        csv_text = ",".join(hdr_cols) + "\n" + ",".join(row_vals) + "\n"
        (project / "02-devices_config.csv").write_text(csv_text, encoding="utf-8")
        (project / "02-devices_config.csv").chmod(0o644)

        subnet_bytes = (ROOT / "DAY0-Prepare/template/02-dhcp-subnet_config.csv").read_bytes()
        (project / "02-dhcp-subnet_config.csv").write_bytes(subnet_bytes)
        (project / "02-dhcp-subnet_config.csv").chmod(0o644)

        wb = openpyxl.Workbook()
        wb.active.title = "IB_Links"
        wb.active.append(["Source", None, "Dest", None])
        wb.active.append(["name", "port", "name", "port"])
        wb.active.append(["ib-leaf-01", "1/1/1", "gpu-01", "mlx5_0"])
        p2p_path = project / "Customer_P2P_v1.0.xlsx"
        wb.save(p2p_path)
        wb.close()
        p2p_path.chmod(0o644)
        (project / "p2p.xlsx").symlink_to(p2p_path.name)

        # Derived inventory `.load-inventory-*`
        inv_dir = Path(tempfile.mkdtemp(prefix=".load-inventory-", dir=project))
        derived_csv = inv_dir / "02-devices_config.csv"
        derived_csv.write_text(csv_text, encoding="utf-8")
        derived_csv.chmod(0o600)

        # `99-output-backup`
        backup_dir = project / "99-output-backup"
        backup_dir.mkdir(mode=0o700, exist_ok=True)
        (backup_dir / ".gitkeep").write_bytes(b"")
        (backup_dir / ".gitkeep").chmod(0o644)

        names = {
            "global": "01-global.yaml",
            "devices": "02-devices_config.csv",
            "subnet": "02-dhcp-subnet_config.csv",
            "p2p": p2p_path.name,
        }
        hashes = {k: hashlib.sha256((project / rel).read_bytes()).hexdigest() for k, rel in names.items()}
        eff_rel = derived_csv.relative_to(project).as_posix()
        eff_sha = hashlib.sha256(derived_csv.read_bytes()).hexdigest()
        dom = project_contract.compute_global_yaml_domain_hashes(gdoc)
        basis = {
            "project": project.name,
            "deployment_scope": deployment_scope,
            "switch_scope": "all",
            "inputs": hashes,
            "input_sources": {"p2p": {"path": p2p_path.name, "sha256": hashes["p2p"]}},
            "generated_inputs": {"effective_devices": {"path": eff_rel, "sha256": eff_sha}},
            "components": {},
            "inventory": [
                {
                    "hostname": "ib-leaf-01",
                    "type": "ib",
                    "eth0_mac": "02:00:00:00:01:21",
                    "eth1_mac": None,
                    "identity_state": "identified",
                }
            ],
            "dhcp_status": "disabled",
        }
        rid = hashlib.sha256(
            json.dumps(basis, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()[:20]
        parent = {
            **basis,
            "input_paths": names,
            "schema_version": 2,
            "release_id": rid,
            "validation": "passed",
            "ztp_delivery_sha256": dom["ztp_delivery_sha256"],
            "independent_ops_sha256": dom["independent_ops_sha256"],
        }
        candidate = LOAD.prepare_current_release(project, parent)
        old_umask = os.umask(0o077)
        try:
            gen_dir = LOAD.stage_pinned_generation(project, candidate.temporary, None)
        finally:
            os.umask(old_umask)
        LOAD.commit_prepared_release(candidate)
        LOAD.commit_pinned_generation(project, gen_dir, expected_current=None)
        return gen_dir, inv_dir

    def test_stage_pinned_generation_sets_0755_on_generation_and_inputs_for_operator_readability(self) -> None:
        project = self.base / "DAY0-Prepare/site-gen"
        gen_dir, inv_dir = self._seed_committed_v2_project(project, deployment_scope="prod")

        generations_root = project / "99-output-ztp/generations"
        self.assertEqual(0o755, stat.S_IMODE(generations_root.lstat().st_mode))
        self.assertEqual(0o755, stat.S_IMODE(gen_dir.lstat().st_mode))
        self.assertEqual(0o755, stat.S_IMODE((gen_dir / "inputs").lstat().st_mode))
        self.assertEqual(0o644, stat.S_IMODE((gen_dir / "current-release.json").lstat().st_mode))
        for frozen_leaf in (gen_dir / "inputs").iterdir():
            self.assertEqual(0o644, stat.S_IMODE(frozen_leaf.lstat().st_mode), frozen_leaf)

        # Hand over `.load-inventory-*` and `99-output-backup` under OwnerModel (`represent`),
        # plus write `active-scope.json`:
        model = W6.OwnerModel()
        model.own_tree(inv_dir, 0, 0)
        model.own_tree(project / "99-output-backup", 0, 0)
        operator = L57.passwd_entry("opuser", OP_UID, OP_GID, self.base / "home-opuser")
        identity = L57.represent(project, operator, owner_uid=OP_UID)
        real_mkstemp = tempfile.mkstemp

        def root_mkstemp(*m_args, **m_kwargs):
            fd, tmp_name = real_mkstemp(*m_args, **m_kwargs)
            model.own(Path(tmp_name), 0, 0)
            return fd, tmp_name

        with model.active(), mock.patch.object(LOAD.tempfile, "mkstemp", side_effect=root_mkstemp):
            LOAD.hand_operator_private_project_dirs(project, identity)
            scope_file = LOAD.write_active_scope_record(project, "prod", identity=identity)

        self.assertEqual((OP_UID, OP_GID), model.owner(inv_dir))
        self.assertEqual(0o700, stat.S_IMODE(inv_dir.lstat().st_mode))
        self.assertEqual((OP_UID, OP_GID), model.owner(inv_dir / "02-devices_config.csv"))
        self.assertEqual(0o600, stat.S_IMODE((inv_dir / "02-devices_config.csv").lstat().st_mode))

        backup_dir = project / "99-output-backup"
        self.assertEqual((OP_UID, OP_GID), model.owner(backup_dir))
        self.assertEqual(0o700, stat.S_IMODE(backup_dir.lstat().st_mode))
        self.assertEqual((OP_UID, OP_GID), model.owner(backup_dir / ".gitkeep"))
        self.assertEqual(0o600, stat.S_IMODE((backup_dir / ".gitkeep").lstat().st_mode))

        self.assertEqual(project / "99-output-ztp/active-scope.json", scope_file)
        self.assertEqual(0o644, stat.S_IMODE(scope_file.lstat().st_mode))
        self.assertEqual((OP_UID, OP_GID), model.owner(scope_file))
        self.assertEqual(
            {"deployment_scope": "prod", "schema_version": 1},
            json.loads(scope_file.read_text(encoding="utf-8")),
        )

        # Verify real `open_release_inventory(project)` succeeds against the `0755` sealed generation
        # and `0700`/`0600` `.load-inventory-*`!
        for parent_dir in project.parents:
            if parent_dir.is_relative_to(self.base):
                parent_dir.chmod(0o755)
        opened = project_contract.open_release_inventory(project)
        self.assertEqual(gen_dir.name, opened.release_id)
        self.assertEqual(inv_dir / "02-devices_config.csv", opened.effective_path)
        self.assertIn(b"ib-leaf-01", opened.effective_payload)

    def test_pure_http_disabled_dhcp_load_generates_initial_monitor_html_and_writes_active_scope(self) -> None:
        # 1) Real `main()` commit in pure HTTP mode (`dhcp=False`, `ztp=False`, `http=True`)
        #    for `--scope prod`, `--scope air`, and `all` invokes `monitor/generate-monitor-html.py`
        #    with `--no-p2p-convert` and the expected `--scope`, writes `active-scope.json`, and
        #    hands over `99-output-backup` & `.load-inventory-*`!
        for scope_val, expected_scope_args in (
            ("prod", ("--scope", "prod")),
            ("air", ("--scope", "air")),
            ("all", ()),
        ):
            with self.subTest(scope=scope_val):
                model = W6.OwnerModel()
                operator = L57.passwd_entry("opuser", OP_UID, OP_GID, self.base / f"op-{scope_val}")
                created_projects: list[Path] = []

                def prepare_project(_arg, *, _scope=scope_val):
                    proj = LOAD.HTTP_ROOT / "DAY0-Prepare/demo"
                    html_stub = LOAD.HTTP_ROOT / "monitor/generate-monitor-html.py"
                    html_stub.parent.mkdir(parents=True, exist_ok=True)
                    html_stub.write_text("#!/usr/bin/env python3\n", encoding="utf-8")
                    (proj / "99-output-backup").mkdir(parents=True, exist_ok=True)
                    (proj / "99-output-backup").chmod(0o755)
                    model.own(proj / "99-output-backup", 0, 0)
                    created_projects.append(proj)
                    return proj

                candidate = SimpleNamespace(committed=False, directory_synced=True, precommit_check=None)

                def fake_commit(prepared, *, _scope=scope_val):
                    proj = created_projects[0]
                    (proj / "99-output-ztp").mkdir(parents=True, exist_ok=True)
                    (proj / "99-output-ztp/current-release.json").write_text(
                        json.dumps({"schema_version": 1, "release_id": "r1", "deployment_scope": _scope}),
                        encoding="utf-8",
                    )
                    prepared.committed = True

                report_stub = SimpleNamespace(
                    build_report=mock.Mock(return_value={}),
                    prepare_generation_report=mock.Mock(return_value=None),
                    commit_prepared_generation_report=mock.Mock(),
                    discard_prepared_generation_report=mock.Mock(),
                )
                args_ns = self.main_args(
                    deployment_scope=scope_val,
                    ztp_monitor_scope="prod" if scope_val == "all" else "auto",
                    ssh_dir=self.base / f"op-{scope_val}/.ssh",
                )
                with model.active(forbid_path_calls=False):
                    result = self.run_load_main(
                        args_ns,
                        self.main_inputs(http=True, dhcp=False, ztp=False),
                        patches={
                            "resolve_project": mock.Mock(side_effect=prepare_project),
                            "_resolve_load_operator": mock.Mock(
                                side_effect=lambda p: L57.represent(p, operator, owner_uid=OP_UID)
                            ),
                            "validate_and_publish_release": mock.Mock(
                                return_value={"schema_version": 1, "release_id": "r1"}
                            ),
                            "prepare_current_release": mock.Mock(return_value=candidate),
                            "commit_prepared_release": mock.Mock(side_effect=fake_commit),
                            "discard_prepared_release": mock.Mock(),
                            "generation_report": report_stub,
                        },
                    )
                self.assertEqual(0, result.rc, result.stderr)
                proj = created_projects[0]
                expected_script = str(result.root / "monitor/generate-monitor-html.py")
                html_runs = [cmd for cmd in result.runs if expected_script in cmd]
                self.assertEqual(
                    [(sys.executable, expected_script, *expected_scope_args, "--no-p2p-convert")],
                    html_runs,
                )
                # `active-scope.json` written with `0644` and `deployment_scope == scope_val`
                active_scope_path = proj / "99-output-ztp/active-scope.json"
                self.assertTrue(active_scope_path.is_file())
                self.assertEqual(0o644, stat.S_IMODE(active_scope_path.lstat().st_mode))
                self.assertEqual(
                    {"deployment_scope": scope_val, "schema_version": 1},
                    json.loads(active_scope_path.read_text(encoding="utf-8")),
                )
                # `99-output-backup` tightened to `0700` and chowned to `(OP_UID, OP_GID)`
                self.assertEqual(0o700, stat.S_IMODE((proj / "99-output-backup").lstat().st_mode))
                self.assertEqual((OP_UID, OP_GID), model.owner(proj / "99-output-backup"))

        # 2) `--dry-run`, `--validation-only`, and `http=False` must NOT run `generate-monitor-html.py`!
        for case_label, extra_args, http_flag, commits in (
            ("dry-run", {"dry_run": True, "deployment_scope": "prod"}, True, False),
            ("validation-only", {"validation_only": True, "deployment_scope": "prod"}, True, True),
            ("http-disabled", {"deployment_scope": "prod"}, False, True),
        ):
            with self.subTest(case=case_label):
                def prep_proj(_arg):
                    proj = LOAD.HTTP_ROOT / "DAY0-Prepare/demo"
                    stub = LOAD.HTTP_ROOT / "monitor/generate-monitor-html.py"
                    stub.parent.mkdir(parents=True, exist_ok=True)
                    stub.write_text("#!/usr/bin/env python3\n", encoding="utf-8")
                    return proj

                cand = SimpleNamespace(committed=False, directory_synced=True, precommit_check=None)
                patches = {"resolve_project": mock.Mock(side_effect=prep_proj)}
                if commits:
                    patches.update({
                        "validate_and_publish_release": mock.Mock(
                            return_value={"schema_version": 1, "release_id": "r1"}
                        ),
                        "prepare_current_release": mock.Mock(return_value=cand),
                        "commit_prepared_release": mock.Mock(
                            side_effect=lambda c: setattr(c, "committed", True)
                        ),
                        "discard_prepared_release": mock.Mock(),
                        "generation_report": SimpleNamespace(
                            build_report=mock.Mock(return_value={}),
                            prepare_generation_report=mock.Mock(return_value=None),
                            commit_prepared_generation_report=mock.Mock(),
                            discard_prepared_generation_report=mock.Mock(),
                        ),
                    })
                res = self.run_load_main(
                    self.main_args(**extra_args),
                    self.main_inputs(http=http_flag, dhcp=False, ztp=False),
                    patches=patches,
                )
                self.assertEqual(0, res.rc, res.stderr)
                html_script_str = str(res.root / "monitor/generate-monitor-html.py")
                self.assertEqual([], [cmd for cmd in res.runs if html_script_str in cmd])

    def test_real_generate_initial_monitor_html_produces_nonempty_page_in_isolated_tree(self) -> None:
        """Cross-script workflow: `11-load.py::generate_initial_monitor_html` -> real `monitor/generate-monitor-html.py`."""
        http_root = self.base / "isolated-http"
        (http_root / "monitor").mkdir(parents=True)
        shutil.copy2(ROOT / "monitor/generate-monitor-html.py", http_root / "monitor/generate-monitor-html.py")
        shutil.copytree(ROOT / "monitor/templates", http_root / "monitor/templates")
        shutil.copytree(ROOT / "monitor/tools", http_root / "monitor/tools")
        shutil.copytree(ROOT / "tools", http_root / "tools", symlinks=True, ignore=shutil.ignore_patterns("project-files", "__pycache__"))
        (http_root / "ztp").mkdir(parents=True)
        shutil.copytree(ROOT / "ztp/tools", http_root / "ztp/tools", symlinks=True, ignore=shutil.ignore_patterns("project-files", "__pycache__"))

        project = http_root / "DAY0-Prepare/site-pure-http"
        for d in (http_root, http_root / "DAY0-Prepare"):
            d.mkdir(parents=True, exist_ok=True)
            d.chmod(0o755)
        self._seed_committed_v2_project(project, deployment_scope="prod")
        (project / "ib.csv").symlink_to("02-devices_config.csv")
        (http_root / "DAY0-Prepare/activate-project").symlink_to(project.name)
        (http_root / "monitor/01-global.yaml").symlink_to("../DAY0-Prepare/activate-project/01-global.yaml")
        (http_root / "monitor/02-devices_config.csv").symlink_to("../DAY0-Prepare/activate-project/02-devices_config.csv")
        (http_root / "monitor/99-output-p2p").symlink_to("../DAY0-Prepare/activate-project/99-output-p2p")
        (http_root / "infiniband/monitor").mkdir(parents=True, exist_ok=True)
        (http_root / "infiniband/monitor/ib.csv").symlink_to("../../DAY0-Prepare/activate-project/ib.csv")
        (project / "99-output-p2p").mkdir(exist_ok=True)

        with ExitStack() as stack:
            stack.enter_context(mock.patch.object(LOAD, "HTTP_ROOT", http_root))
            stack.enter_context(redirect_stdout(io.StringIO()))
            ran = LOAD.generate_initial_monitor_html(deployment_scope="prod")
        self.assertTrue(ran)
        rendered_html = http_root / "monitor/monitor.html"
        self.assertTrue(rendered_html.is_file())
        self.assertEqual(0o644, stat.S_IMODE(rendered_html.lstat().st_mode))
        html_text = rendered_html.read_text(encoding="utf-8")
        self.assertTrue(html_text.startswith("<!DOCTYPE html>"))
        self.assertGreater(len(html_text), 10000)
        self.assertIn("Switch Status", html_text)
        log_text = (http_root / "monitor/generate-monitor.log").read_text(encoding="utf-8")
        self.assertIn("页面数据范围: prod", log_text)
        self.assertIn("--no-p2p-convert", log_text)


if __name__ == "__main__":
    unittest.main()
