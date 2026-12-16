"""I-006 WP-6 (v3.1.2 M6): load checks and repairs the project's permissions for its operator.

Expectations come from the owner's decision, the issue, the design and the guide, never from the implementation:
- 问题文档 I-006: owner 2026-10-27 decided that load checks and repairs permissions at its start (:331, :407);
  scheme item 7.3 (:302): a wrong owner names the path, the actual and expected uid/gid and a chown command;
- design 设计/I-006与R-005实现计划.md §4.1 (root-private state in the project is system side), §4.4 (scope,
  remove group/other write, --dry-run lists, never replace a public key), §4.6 (a second run changes nothing),
  §6 #3 (never follow a link);
- v3.1.2 guide WP-6 (test table #1-#14) with O7 ③ (no link followed, never outside the project, a third-party
  owner lists everything and stops), O8 (the repair precedes the HTTP public-source gate, which stays read-only),
  O9 (only tighten, except the fixed modes: the project and its top-level *.pub, ~/.ssh 0700, the private key
  0600, the public key 0644; the group is the passwd primary group; Linux management server, systemd, outside
  --dry-run; dry-run lists; one [PERM] line per change), O10 ① (the project plus the operator's ~/.ssh,
  id_ed25519, id_ed25519.pub; never the code tree), O11 ③ (once more when load ends, success or failure); the
  owner accepted every default on 2026-11-07 (「同意你在v3.1.2里的默认建议」, relayed by http dev);
- http dev's WP-6 brief (2026-11-09): the operator is main's load_identity and None does nothing (the Docker
  supervisor stays v3.1.1's); root on its own project (方式 B) is repaired too, towards root; the exclusion list
  is 11-load's ROOT_PRIVATE_PROJECT_STATE (agentOP report 4.4); the release members belong to the operator before
  12-ztp-monitor restarts (the W12 boundary, agentW12 report section 7); what a rollback receipt binds with
  ctime (the five 99-output-dhcp publications, the project's top-level *.pub) is left alone while a failed load
  leaves its receipt for the next load (agentOP report 4.4, constraints 1-3);
- http dev 2026-11-09, c-16 (guide WP-6 :748 on O9 「dry-run 只列」, owner 2026-11-07 :225): the operator's own
  --dry-run without sudo (action "self") lists the [PERM] lines the sudo --dry-run lists and changes nothing.

Root is never real here.  These tests run as a regular user and play root through
operator_identity.resolve_operator on injected inputs (test_load_operator_contract's helpers).  The owners a
root load would meet are modelled in 11-load's own ``os`` view (OwnerModel): os.fchown records the call and
moves the modelled owner, nothing else changes; os.fchmod is real because every file belongs to the test user
(guide 2.2 #6: os.geteuid is never mocked).
"""

from __future__ import annotations

from contextlib import ExitStack, contextmanager, redirect_stdout
import hashlib
import inspect
import io
import os
from pathlib import Path
import pwd
import socket
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from test_cases import test_load_collection_worker_contract as M3
from test_cases import test_load_operator_contract as L57
from test_cases.module_loader import load_script
from test_cases.test_ssh_key_preparation_contract import public_line


ROOT = Path(__file__).resolve().parents[1]
LOAD = load_script("load_permission_repair_contract_load", ROOT / "DAY0-Prepare/11-load.py")
REPAIR = LOAD.repair_project_permissions
ME = pwd.getpwuid(os.geteuid())
OP_UID = ME.pw_uid + 1          # a non-root operator who is not the test user: its owners are modelled
OP_GID = os.getegid() + 7       # its passwd primary group, deliberately not the running egid (O9)
THIRD_UID = ME.pw_uid + 2       # neither root nor the operator
SYSTEMD = SimpleNamespace(name="systemd")


def mode(path: Path) -> int:
    return stat.S_IMODE(os.lstat(path).st_mode)


def key(path: Path) -> tuple[int, int]:
    metadata = os.lstat(path)
    return metadata.st_dev, metadata.st_ino


def perm_line(path: Path, before: tuple[int, int, int], after: tuple[int, int, int]) -> str:
    """Guide WP-6 / O9: ``[PERM] <路径> <原属主:组 原模式> -> <新属主:组 新模式>``."""
    return (f"[PERM] {path} {before[0]}:{before[1]} {before[2]:04o} "
            f"-> {after[0]}:{after[1]} {after[2]:04o}")


def perm_lines(output: str) -> list[str]:
    """The per-entry lines (an absolute path follows the tag); the summary line is not one of them."""
    return [line for line in output.splitlines() if line.startswith("[PERM] /")]


class OwnerModel:
    """11-load's own ``os`` view with modelled owners, keyed by inode.

    stat, lstat and fstat report the modelled uid:gid; os.fchown records (inode, uid, gid) and moves the model;
    os.fchmod records (inode, mode) and really runs.  ``forbid_path_calls`` makes chmod/chown by path fail the
    test: the repair changes only descriptors it holds (guide WP-6 two phases).
    """

    def __init__(self) -> None:
        self.owners: dict[tuple[int, int], tuple[int, int]] = {}
        self.chowns: list[tuple[tuple[int, int], int, int]] = []
        self.chmods: list[tuple[tuple[int, int], int]] = []

    def own(self, path: Path, uid: int, gid: int) -> None:
        self.owners[key(path)] = (uid, gid)

    def own_tree(self, top: Path, uid: int, gid: int) -> None:
        """``top`` and everything below it, links themselves included and never followed."""
        self.own(top, uid, gid)
        for directory, dirnames, filenames in os.walk(top):
            for name in (*dirnames, *filenames):
                self.own(Path(directory, name), uid, gid)

    def owner(self, path: Path) -> tuple[int, int]:
        metadata = os.lstat(path)
        return self.owners.get((metadata.st_dev, metadata.st_ino), (metadata.st_uid, metadata.st_gid))

    def changed(self) -> set[tuple[int, int]]:
        return {entry for entry, _uid, _gid in self.chowns} | {entry for entry, _mode in self.chmods}

    def _view(self, metadata):
        modelled = self.owners.get((metadata.st_dev, metadata.st_ino))
        if modelled is None:
            return metadata
        fields = {name: getattr(metadata, name) for name in dir(metadata) if name.startswith("st_")}
        fields["st_uid"], fields["st_gid"] = modelled
        return SimpleNamespace(**fields)

    @contextmanager
    def active(self, *, forbid_path_calls: bool = True):
        real_stat, real_lstat, real_fstat, real_fchmod = os.stat, os.lstat, os.fstat, os.fchmod
        namespace = SimpleNamespace(**{name: getattr(os, name) for name in dir(os)})
        namespace.stat = lambda *args, **kwargs: self._view(real_stat(*args, **kwargs))
        namespace.lstat = lambda *args, **kwargs: self._view(real_lstat(*args, **kwargs))
        namespace.fstat = lambda descriptor: self._view(real_fstat(descriptor))

        def fchown(descriptor, uid, gid):
            metadata = real_fstat(descriptor)
            entry = (metadata.st_dev, metadata.st_ino)
            self.chowns.append((entry, uid, gid))
            self.owners[entry] = (uid, gid)

        def fchmod(descriptor, value):
            metadata = real_fstat(descriptor)
            self.chmods.append(((metadata.st_dev, metadata.st_ino), value))
            real_fchmod(descriptor, value)

        namespace.fchown, namespace.fchmod = fchown, fchmod
        if forbid_path_calls:
            for name in ("chown", "lchown", "chmod", "lchmod"):
                setattr(namespace, name, mock.Mock(side_effect=AssertionError(f"repair by path ({name})")))
        with mock.patch.object(LOAD, "os", namespace):
            yield self


def repair(project: Path, identity, ssh_dir: Path | None, **options) -> tuple[int, str]:
    values = dict(host_os="Linux", host_role="management-server", backend=SYSTEMD, dry_run=False)
    values.update(options)
    output = io.StringIO()
    with redirect_stdout(output):
        count = REPAIR(project, identity, ssh_dir, **values)
    return count, output.getvalue()


class PermissionRepairTests(M3.SystemdLoadMainFixture, unittest.TestCase):
    """问题文档 I-006 :331（owner 2026-10-27：load 开头检查并自动改正权限）；指导 WP-6；O7 ③、O8～O11。"""

    load_module = LOAD

    def setUp(self) -> None:
        self.base = L57.temporary_root(self)
        self.project = self.base / "DAY0-Prepare/demo"
        self.project.mkdir(parents=True)
        self.project.chmod(0o755)
        self.ssh = self.base / "home/.ssh"
        self.operator = L57.passwd_entry("opuser", OP_UID, OP_GID, self.base / "home")
        self.model = OwnerModel()
        self.model.own(self.project, 0, 0)
        self.expected_owner = (OP_UID, OP_GID)

    # ---- fixture helpers -------------------------------------------------------------------------------
    def identity(self):
        """sudo by the operator on the project the operator owns: root acts for the operator."""
        return L57.represent(self.project, self.operator, owner_uid=OP_UID)

    def write(self, relative: str, value: int, *, uid: int = 0, gid: int = 0, data: bytes = b"fixture\n") -> Path:
        path = self.project / relative
        for parent in reversed(list(path.relative_to(self.project).parents)[:-1]):
            directory = self.project / parent
            if not directory.exists():
                directory.mkdir()
                directory.chmod(0o755)
                self.model.own(directory, uid, gid)
        path.write_bytes(data)
        path.chmod(value)
        self.model.own(path, uid, gid)
        return path

    def mkdir(self, relative: str, value: int, *, uid: int = 0, gid: int = 0) -> Path:
        path = self.project / relative
        path.mkdir(parents=True)
        path.chmod(value)
        self.model.own(path, uid, gid)
        return path

    def run_repair(self, identity=None, **options) -> tuple[int, str]:
        with self.model.active():
            return repair(self.project, self.identity() if identity is None else identity, self.ssh, **options)

    # ---- guide WP-6 table #1-#13: the function ---------------------------------------------------------
    def test_private_project_dir_is_opened_to_0755_and_recorded(self) -> None:
        # #1 owner 2026-10-27（问题文档 :331）；设计 §4.4；O9：项目根固定 0755，每项一行 [PERM]。
        self.project.chmod(0o700)
        self.model.own(self.project, OP_UID, OP_GID)
        self.write("01-global.yaml", 0o644, uid=OP_UID, gid=OP_GID)
        count, output = self.run_repair()
        self.assertEqual(0o755, mode(self.project))
        self.assertEqual(
            [perm_line(self.project, (OP_UID, OP_GID, 0o700), (OP_UID, OP_GID, 0o755))], perm_lines(output),
        )
        self.assertEqual(1, count)

    def test_group_and_other_write_bits_are_removed(self) -> None:
        # #2 设计 §4.4；O9「其余只去组和其他人写」：不加任何位，也不去掉别的位。
        cases = {
            "a.csv": (0o666, 0o644), "b.txt": (0o664, 0o644), "c.txt": (0o620, 0o600),
            "run.sh": (0o700, 0o700), "d.txt": (0o646, 0o644),
        }
        for name, (before, _after) in cases.items():
            self.write(name, before)
        for name, before in (("99-output-eth", 0o777), ("99-output-eth/r1", 0o775)):
            self.mkdir(name, before)
        self.write("99-output-eth/r1/leaf-01.yaml", 0o664)
        self.run_repair()
        for name, (_before, after) in cases.items():
            self.assertEqual(after, mode(self.project / name), name)
        self.assertEqual(0o755, mode(self.project / "99-output-eth"))
        self.assertEqual(0o755, mode(self.project / "99-output-eth/r1"))
        self.assertEqual(0o644, mode(self.project / "99-output-eth/r1/leaf-01.yaml"))

    def test_existing_0600_secrets_stay_0600(self) -> None:
        # #3 O9「只收紧不放宽」：cre.json、auto.env 仍是 0600（只交给操作员）。
        secrets = (self.write("cre.json", 0o600),
                   self.write("99-output-ib_nvl/bringup/xdr-initial-setup-logs/auto.env", 0o600))
        self.run_repair()
        for path in secrets:
            self.assertEqual(0o600, mode(path), path)
            self.assertEqual(self.expected_owner, self.model.owner(path), path)

    def test_fixed_modes_for_pub_and_ssh_items(self) -> None:
        # #4 O9 固定清单：项目根的 *.pub 0644，~/.ssh 0700，私钥 0600，公钥 0644（_open_management_pair 的要求）；
        # O10 ① 只管 ~/.ssh 的这三项（I-014：~/.ssh 是共用目录，别的文件不动）。
        laptop = self.write("laptop.pub", 0o600)
        management = self.write("mgmt-server.pub", 0o664)
        nested = self.write("keys/extra.pub", 0o600)
        self.ssh.mkdir(parents=True)
        self.ssh.chmod(0o755)
        self.model.own(self.ssh, OP_UID, OP_GID)
        items = {}
        for name, before in (("id_ed25519", 0o644), ("id_ed25519.pub", 0o600), ("known_hosts", 0o666)):
            items[name] = self.ssh / name
            items[name].write_bytes(b"fixture\n")
            items[name].chmod(before)
            self.model.own(items[name], OP_UID, OP_GID)
        self.run_repair()
        self.assertEqual(0o644, mode(laptop))
        self.assertEqual(0o644, mode(management))
        self.assertEqual(0o600, mode(nested))        # not at the project root: only tightened
        self.assertEqual(0o700, mode(self.ssh))
        self.assertEqual(0o600, mode(items["id_ed25519"]))
        self.assertEqual(0o644, mode(items["id_ed25519.pub"]))
        self.assertEqual(0o666, mode(items["known_hosts"]))
        self.assertNotIn(key(items["known_hosts"]), self.model.changed())

    def test_symlinks_are_skipped_not_followed(self) -> None:
        # #5 设计 §6 第 3 条（不跟随）；O7 ③；指导 WP-6「遇到链接：跳过链接本身，不跟随、不改、不报错」：链接目标
        # 不看，所以目标属于第三方也不报错，--dry-run 也不列它。
        outside = self.base / "outside"
        outside.mkdir()
        outside.chmod(0o777)
        target = outside / "target.txt"
        target.write_bytes(b"outside\n")
        target.chmod(0o666)
        self.model.own_tree(outside, THIRD_UID, OP_GID)
        real = self.write("real.txt", 0o666)
        links = {
            "p2p": outside, "alias.txt": Path("real.txt"), "dangling": Path("missing"),
            "escape.pub": Path("../../outside/target.txt"),
        }
        for name, value in links.items():
            (self.project / name).symlink_to(value)
            self.model.own(self.project / name, 0, 0)
        self.ssh.mkdir(parents=True)
        self.ssh.chmod(0o700)
        self.model.own(self.ssh, OP_UID, OP_GID)
        (self.ssh / "id_ed25519.pub").symlink_to(target)
        before = {name: (key(self.project / name), os.readlink(self.project / name)) for name in links}
        _count, listed = self.run_repair(dry_run=True)
        self.assertEqual([perm_line(self.project, (0, 0, 0o755), (OP_UID, OP_GID, 0o755)),
                          perm_line(real, (0, 0, 0o666), (OP_UID, OP_GID, 0o644))], perm_lines(listed))
        self.run_repair()
        self.assertEqual(0o644, mode(real))
        self.assertEqual(0o777, mode(outside))
        self.assertEqual(0o666, mode(target))
        for path in (outside, target, self.ssh / "id_ed25519.pub", *(self.project / name for name in links)):
            self.assertNotIn(key(path), self.model.changed(), path)
        self.assertEqual(before, {name: (key(self.project / name), os.readlink(self.project / name))
                                  for name in links})

    def test_foreign_owner_lists_all_and_stops_before_any_change(self) -> None:
        # #6 O7 ③（第三方属主列出全部并停止，什么都不改）；问题文档 :302（路径、实际和期望的 uid/gid、chown 命令）。
        self.project.chmod(0o700)
        self.mkdir("sub", 0o755)
        foreign = (self.write("a.txt", 0o666, uid=THIRD_UID, gid=OP_GID),
                   self.write("sub/b.txt", 0o644, uid=THIRD_UID, gid=OP_GID))
        plain = self.write("c.txt", 0o666)
        with self.assertRaises(LOAD.LoadError) as caught:
            self.run_repair()
        message = str(caught.exception)
        for path in foreign:
            self.assertIn(os.fspath(path), message)
        self.assertEqual(2, message.count(f"{THIRD_UID}:{OP_GID}"), message)
        self.assertEqual(2, message.count(f"sudo chown {OP_UID}:{OP_GID} "), message)
        self.assertEqual(([], []), (self.model.chowns, self.model.chmods))
        self.assertEqual(0o700, mode(self.project))
        self.assertEqual(0o666, mode(plain))
        self.assertEqual(0o666, mode(foreign[0]))

    def test_dry_run_lists_and_changes_nothing(self) -> None:
        # #7 设计 §4.4；O9：--dry-run 只列。
        self.project.chmod(0o700)
        loose = self.write("a.csv", 0o666)
        count, output = self.run_repair(dry_run=True)
        self.assertEqual([
            perm_line(self.project, (0, 0, 0o700), (OP_UID, OP_GID, 0o755)),
            perm_line(loose, (0, 0, 0o666), (OP_UID, OP_GID, 0o644)),
        ], perm_lines(output))
        self.assertEqual(2, count)
        self.assertEqual(([], []), (self.model.chowns, self.model.chmods))
        self.assertEqual((0o700, 0o666), (mode(self.project), mode(loose)))

    def test_plain_user_dry_run_lists_what_the_sudo_run_would_change(self) -> None:
        # #7 c-16（http dev 2026-11-09 改落地；O9「dry-run 只列」，owner 11-07 已定，指导 :225、WP-6 :736、:748）：
        # Linux 管理服务器上 U 不加 sudo（动作 self）跑 --dry-run，逐项列出的 [PERM] 行与 U 经 sudo（represent）的
        # --dry-run 逐字相同，汇总是 dry-run 那一句，没有任何 fchown、fchmod；同样的输入不带 --dry-run 时仍是 0 项、
        # 没有输出（非 root 的正式 load 先被 WP-5 拒）。root 私有状态照样整棵跳过（指导 1.3、WP-6 排除清单）。
        self.project.chmod(0o700)
        self.model.own(self.project, OP_UID, OP_GID)
        loose = self.mkdir("sub", 0o775, uid=OP_UID, gid=OP_GID)
        self.mkdir("99-output-ztp", 0o755, uid=OP_UID, gid=OP_GID)
        root_written = self.write("99-output-ztp/ztp-monitor.pid", 0o644)
        self.write("99-output-ztp/generations/0123456789abcdef0123/current-release.json", 0o666)
        laptop = self.write("laptop.pub", 0o600, uid=OP_UID, gid=OP_GID)
        self.ssh.mkdir(parents=True)
        self.ssh.chmod(0o755)
        self.model.own(self.ssh, OP_UID, OP_GID)
        expected = sorted([
            perm_line(self.project, (OP_UID, OP_GID, 0o700), (OP_UID, OP_GID, 0o755)),
            perm_line(loose, (OP_UID, OP_GID, 0o775), (OP_UID, OP_GID, 0o755)),
            perm_line(root_written, (0, 0, 0o644), (OP_UID, OP_GID, 0o644)),
            perm_line(laptop, (OP_UID, OP_GID, 0o600), (OP_UID, OP_GID, 0o644)),
            perm_line(self.ssh, (OP_UID, OP_GID, 0o755), (OP_UID, OP_GID, 0o700)),
        ])
        plain = L57.resolution(self.project, euid=OP_UID, entries=(self.operator,), owner_uid=OP_UID)
        self.assertEqual(("self", OP_UID), (plain.action, plain.operator.uid))
        sudo_count, sudo_output = self.run_repair(dry_run=True)
        self.assertEqual(expected, sorted(perm_lines(sudo_output)))
        count, output = self.run_repair(plain, dry_run=True)
        self.assertEqual(expected, sorted(perm_lines(output)))
        self.assertEqual(sudo_output.splitlines(), output.splitlines())
        summary = [line for line in output.splitlines() if line not in perm_lines(output)]
        self.assertEqual(1, len(summary), output)
        self.assertTrue(summary[0].startswith(f"[PERM] dry-run：以上 {len(expected)} 项只列出，没有改动（"), summary)
        self.assertEqual((len(expected), len(expected)), (sudo_count, count))
        self.assertEqual(([], []), (self.model.chowns, self.model.chmods))
        self.assertEqual((0, ""), self.run_repair(plain))
        self.assertEqual(([], []), (self.model.chowns, self.model.chmods))
        self.assertEqual((0o700, 0o755, 0o775, 0o600), (mode(self.project), mode(self.ssh), mode(loose), mode(laptop)))
        self.assertEqual((0, 0), self.model.owner(root_written))

    def test_second_run_changes_nothing(self) -> None:
        # #8 设计 §4.6「改完再跑一次不再有改动」。
        self.project.chmod(0o700)
        self.write("a.csv", 0o666)
        self.mkdir("99-output-eth", 0o775)
        first, _output = self.run_repair()
        recorded = (list(self.model.chowns), list(self.model.chmods))
        second, output = self.run_repair()
        self.assertGreaterEqual(first, 3)
        self.assertEqual(0, second)
        self.assertEqual([], perm_lines(output))
        self.assertEqual(recorded, (self.model.chowns, self.model.chmods))

    def test_fchown_targets_operator_uid_and_primary_gid(self) -> None:
        # #9 O9：属主是操作员 uid，属组是 passwd 主组 pw_gid（sudo 下 egid 是 0，不能用）。
        self.assertNotEqual(os.getegid(), OP_GID)
        entries = (self.project, self.write("a.csv", 0o644), self.mkdir("99-output-ztp", 0o755),
                   self.write("99-output-ztp/.gitkeep", 0o644))
        self.run_repair()
        self.assertEqual({(OP_UID, OP_GID)}, {(uid, gid) for _entry, uid, gid in self.model.chowns})
        self.assertEqual({key(path) for path in entries}, {entry for entry, _uid, _gid in self.model.chowns})

    def test_root_private_state_is_excluded(self) -> None:
        # #10 设计 §4.1（系统侧）；指导 1.3、WP-6 排除清单；任务书第 3、7 条：复用 ROOT_PRIVATE_PROJECT_STATE
        # （agentOP 4.4 的 12 类），ztp-monitor.control（root:www-data 0664）不改。
        for pattern in ("99-output-ztp/manual-config-sync", "99-output-ztp/configuration-methods",
                        "99-output-dhcp/.load-dhcp-candidate-*", "99-output-ztp/ztp-monitor.control"):
            self.assertIn(pattern, LOAD.ROOT_PRIVATE_PROJECT_STATE)
        private_files = (
            "99-output-ztp/load-records/current_success.json",
            "99-output-ztp/load-records/attempt-0123456789abcdef0123456789abcdef.json",
            "99-output-ztp/manual-config-sync/scope/.authority",
            "99-output-ztp/configuration-methods/method/.authority",
            "99-output-dhcp/.load-dhcp-candidate-a1/dhcpd.conf",
            ".load-inventory-b2/devices.csv",
            "99-output-backup/2026/leaf-01.yaml",
            ".99-output-backup.retention.lock",
            ".99-output-backup.retention.jsonl",
            ".99-output-backup.retention-migration.json",
            "99-output-ztp/.ztp-monitor.pid.lock",
            "99-output-ztp/..collection-attribution.json.lock",
            "99-output-ztp/generations/0123456789abcdef0123/current-release.json",
            "99-output-ztp/rollback-receipts/0123456789abcdef0123/receipt.json",
        )
        for name in private_files:
            self.write(name, 0o666)
        control = self.write("99-output-ztp/ztp-monitor.control", 0o664, gid=33)
        private_paths = [self.project / name for name in private_files]
        for name in private_files:
            for parent in list(Path(name).parents)[:-1]:
                if LOAD._root_private_project_state(parent.as_posix()):
                    (self.project / parent).chmod(0o777)
                    private_paths.append(self.project / parent)
        control_ok = self.write("99-output-ztp/.gitkeep", 0o666)
        (self.project / "99-output-dhcp").chmod(0o777)
        before = {path: mode(path) for path in private_paths}
        self.run_repair()
        for path in private_paths:
            self.assertNotIn(key(path), self.model.changed(), path)
            self.assertEqual(before[path], mode(path), path)
            self.assertEqual((0, 0), self.model.owner(path), path)
        self.assertNotIn(key(control), self.model.changed())
        self.assertEqual(((0, 33), 0o664), (self.model.owner(control), mode(control)))
        self.assertEqual((self.expected_owner, 0o644), (self.model.owner(control_ok), mode(control_ok)))
        self.assertEqual(0o755, mode(self.project / "99-output-dhcp"))

    def test_mgmt_pub_not_operator_key_is_reported_not_replaced(self) -> None:
        # #11 设计 §4.4 最后一条：mgmt-server.pub 不是操作员的 key 时按现有 mismatch 检查报错，不自动换。
        project = L57.public_project(self.base / "keys-project")
        management = project / "mgmt-server.pub"
        other_key = public_line("ssh-ed25519", 91, "not-the-operator")
        management.write_bytes(other_key)
        management.chmod(0o600)
        ssh = L57.service_pair(self.base / "keys-home/.ssh")
        operator = L57.passwd_entry(ME.pw_name, ME.pw_uid, ME.pw_gid, self.base / "keys-home")
        with self.model.active():
            count, _output = repair(project, L57.represent(project, operator), ssh)
        self.assertGreaterEqual(count, 1)
        self.assertEqual(0o644, mode(management))
        self.assertEqual(other_key, management.read_bytes())
        with self.assertRaisesRegex(LOAD.LoadError, "management public key mismatch"):
            LOAD.prepare_pubkeys(
                project, ssh_dir=ssh, dry_run=False, inject_management_key=True,
                allow_management_key_generation=False, identity=L57.runs_as_self(project),
            )
        self.assertEqual(other_key, management.read_bytes())

    def test_code_tree_pointer_and_links_untouched(self) -> None:
        # #12 设计 §4.1（系统侧）；指导 1.3（指针和树内链接由 root 建、不改属主）；O10 ①（代码树不碰）。
        tree = self.base
        day0 = tree / "DAY0-Prepare"
        day0.chmod(0o775)
        pointer = day0 / "activate-project"
        pointer.symlink_to("demo")
        publickey = tree / "ztp/config/publickey"
        publickey.mkdir(parents=True)
        publickey.chmod(0o775)
        published = publickey / "mgmt-server.pub"
        published.symlink_to("../../../DAY0-Prepare/activate-project/mgmt-server.pub")
        lock = tree / "ethernet/monitor/cron.lock"
        lock.parent.mkdir(parents=True)
        lock.write_bytes(b"")
        lock.chmod(0o666)
        code_tree = (tree, day0, pointer, tree / "ztp", tree / "ztp/config", publickey, published,
                     tree / "ethernet", tree / "ethernet/monitor", lock)
        for path in code_tree:
            self.model.own(path, 0, 0)
        self.write("mgmt-server.pub", 0o644)
        inside = self.write("x.txt", 0o666)
        before = {path: mode(path) for path in code_tree}
        self.run_repair()
        for path in code_tree:
            self.assertNotIn(key(path), self.model.changed(), path)
            self.assertEqual(before[path], mode(path), path)
        self.assertEqual((self.expected_owner, 0o644), (self.model.owner(inside), mode(inside)))

    def test_runs_only_on_linux_management_server_systemd(self) -> None:
        # #13 O9：只在 Linux、management-server、systemd、非 dry-run 时改；任务书第 4 条：load_identity 为 None
        # （Docker supervisor 或算出之前）什么都不做。非 root 运行（Linux 管理服务器上只可能是 --dry-run，
        # WP-5 root 检查，问题文档 :299-303）不改，dry-run 时逐项列出（c-16，见
        # test_plain_user_dry_run_lists_what_the_sudo_run_would_change；本条只测非 dry-run，断言不变）。
        # 方式 B（root 跑 root 的项目）照常改，期望属主是 root。
        self.project.chmod(0o700)
        loose = self.write("a.csv", 0o666)
        cases = {
            "macOS": dict(host_os="Darwin"),
            "workstation": dict(host_role="workstation"),
            "supervisor": dict(backend=SimpleNamespace(name="supervisor")),
            "no backend": dict(backend=None),
        }
        identities = {"identity None": None, "plain user": L57.runs_as_self(self.project)}
        for label, options in (*cases.items(), *((name, {}) for name in identities)):
            with self.subTest(label), self.model.active():
                identity = identities[label] if label in identities else self.identity()
                count, output = repair(self.project, identity, self.ssh, **options)
                self.assertEqual((0, ""), (count, output))
                self.assertEqual(([], []), (self.model.chowns, self.model.chmods))
                self.assertEqual((0o700, 0o666), (mode(self.project), mode(loose)))
        root_entry = L57.passwd_entry("root", 0, 0, self.base / "root-home")
        own_project = L57.resolution(self.project, euid=0, entries=(root_entry,), owner_uid=0)
        self.assertEqual(("self", 0), (own_project.action, own_project.operator.uid))
        count, _output = self.run_repair(own_project)
        self.assertEqual(2, count)
        self.assertEqual((0o755, 0o644), (mode(self.project), mode(loose)))
        self.assertEqual([], self.model.chowns)          # 方式 B: root's project stays root's
        count, _output = self.run_repair()
        self.assertEqual(2, count)                       # root acting for the operator: both handed over
        self.assertEqual({(OP_UID, OP_GID)}, {(uid, gid) for _entry, uid, gid in self.model.chowns})

    # ---- guide WP-6 table #14 and the call points through main() ------------------------------------
    def _main_operator(self) -> pwd.struct_passwd:
        """The operator for a main() run: the test user with a private home, so real owners are its own."""
        return L57.passwd_entry(ME.pw_name, ME.pw_uid, ME.pw_gid, self.base / "operator-home")

    def _recorded_repair(self, seen: list):
        def record(*args, **kwargs):
            seen.append(("repair", kwargs.get("receipt_bound", False)))
            return REPAIR(*args, **kwargs)
        return record

    def test_repair_precedes_http_prewrite_gate(self) -> None:
        # #14 O8（owner 2026-11-07「同意你在v3.1.2里的默认建议」，http dev 转述）：0700 的项目被改正、逐项记录、
        # 然后通过闸门，闸门本身只读；开工核对 P8-1：改正在 RV4 指针检查之后、任何监控停止和冻结之前。
        operator = self._main_operator()
        seen: list = []

        def private_project(_argument):
            project = LOAD.HTTP_ROOT / "DAY0-Prepare/demo"
            project.chmod(0o700)
            seen.append(("resolved", project.lstat()))
            return project

        def gate(project, **kwargs):
            seen.append(("gate", mode(project), kwargs.get("identity")))

        stop = mock.Mock(side_effect=lambda *_args: seen.append(("stop-monitor",)) or ())
        result = self.run_load_main(
            self.main_args(deployment_scope="prod", ssh_dir=self.base / "operator-home/.ssh"),
            self.main_inputs(http=True, dhcp=False),
            patches={
                "resolve_project": mock.Mock(side_effect=private_project),
                "_resolve_load_operator": mock.Mock(side_effect=lambda project: L57.represent(project, operator)),
                "repair_project_permissions": self._recorded_repair(seen),
                "require_http_project_source_access": mock.Mock(side_effect=gate),
                "stop_native_ztp_monitors": stop,
            },
        )
        self.assertEqual(0, result.rc, result.stderr)
        kinds = [event[0] for event in seen]
        self.assertEqual(["resolved", "repair", "gate", "stop-monitor"], kinds[:4])
        self.assertEqual(("repair", False), seen[1])
        self.assertEqual(0o755, seen[2][1])               # the gate saw the repaired project
        self.assertIsNotNone(seen[2][2])                  # and compared it with the operator
        before = seen[0][1]
        project = result.project
        self.assertIn(perm_line(project, (before.st_uid, before.st_gid, 0o700),
                                (ME.pw_uid, ME.pw_gid, 0o755)), perm_lines(result.stdout))

    def test_load_end_repair_runs_on_success_and_failure(self) -> None:
        # O11 ③ 与指导 WP-5 表（load 结束时成功或失败都再跑一次改正，L57 P6 交本包）；任务书第 5 条第 3 处：
        # 覆盖 setup 子进程以 root 新建的文件（M2 的 infra-neutral.conf）和 umask 002 下建成 0775 的中间目录。
        for outcome in ("success", "failure"):
            with self.subTest(outcome):
                model = OwnerModel()
                seen: list = []
                operator = self._main_operator()
                created: dict[str, Path] = {}

                def existing_project(_argument):
                    return LOAD.HTTP_ROOT / "DAY0-Prepare/demo"

                def setup_child(*_args, **_kwargs):
                    # the setup child runs as root under umask 002 (agentM2 report section 8; L57 P5)
                    project = LOAD.HTTP_ROOT / "DAY0-Prepare/demo"
                    tool_root = project / "infiniband/bringup/xdr-initial-setup"
                    tool_root.mkdir(parents=True)
                    for directory in (project / "infiniband", project / "infiniband/bringup", tool_root):
                        directory.chmod(0o775)
                        model.own(directory, 0, 0)
                    conf = tool_root / "infra-neutral.conf"
                    conf.write_bytes(b"NTP=192.0.2.1\n")
                    conf.chmod(0o644)
                    model.own(conf, 0, 0)
                    created["conf"] = conf
                    seen.append(("activate",))

                def late_root_file(*_args, **_kwargs):
                    # after the release-member handover: only the end-of-load repair can still reach it
                    project = LOAD.HTTP_ROOT / "DAY0-Prepare/demo"
                    output = project / "99-output-ztp"
                    output.mkdir()
                    output.chmod(0o775)
                    model.own(output, 0, 0)
                    late = output / "late.json"
                    late.write_bytes(b"{}\n")
                    late.chmod(0o664)
                    model.own(late, 0, 0)
                    created["late"] = late
                    seen.append(("late",))

                patches = {
                    "resolve_project": mock.Mock(side_effect=existing_project),
                    "_resolve_load_operator": mock.Mock(side_effect=lambda project: L57.represent(project, operator)),
                    "repair_project_permissions": self._recorded_repair(seen),
                    "activate_project": mock.Mock(side_effect=setup_child),
                    "reset_completion_handoff_state": mock.Mock(side_effect=late_root_file),
                }
                if outcome == "failure":
                    patches["generate_configs"] = mock.Mock(side_effect=LOAD.LoadError("fixture stop after setup"))
                with model.active(forbid_path_calls=False):
                    result = self.run_load_main(
                        self.main_args(deployment_scope="prod", ssh_dir=self.base / "operator-home/.ssh"),
                        self.main_inputs(http=False, dhcp=False), patches=patches,
                    )
                owner = (ME.pw_uid, ME.pw_gid)
                conf = created["conf"]
                self.assertEqual((owner, 0o644), (model.owner(conf), mode(conf)))
                for directory in (conf.parent, conf.parent.parent, conf.parent.parent.parent):
                    self.assertEqual((owner, 0o755), (model.owner(directory), mode(directory)), directory)
                repairs = [index for index, event in enumerate(seen) if event[0] == "repair"]
                if outcome == "success":
                    self.assertEqual(0, result.rc, result.stderr)
                    late = created["late"]
                    self.assertEqual((owner, 0o644), (model.owner(late), mode(late)))
                    self.assertGreater(repairs[-1], seen.index(("late",)))
                    self.assertEqual(3, len(repairs))
                else:
                    self.assertEqual(1, result.rc)
                    self.assertIn("fixture stop after setup", result.stderr)
                    self.assertNotIn("late", created)
                    self.assertEqual(2, len(repairs))
                self.assertGreater(repairs[-1], seen.index(("activate",)))

    def test_release_members_belong_to_operator_before_monitor_starts(self) -> None:
        # 任务书第 5 条第 4 处（W12 交界，agentW12 报告第 7 节）：release 成员（current-release.json、
        # 99-output-*/<release>/ 的 manifest、.published-complete、<host>.yaml）在 monitor 重启之前交给操作员，
        # 否则方式 A 下 12-ztp-monitor 的 _method_release_text 一律否决 F02 方法观察。提交之后已在回执窗口外：
        # 这时发布的 99-output-dhcp 五个文件也一起交出（agentOP 4.4 约束 1）。
        model = OwnerModel()
        seen: list = []
        at_monitor: dict[str, tuple[int, int]] = {}
        operator = self._main_operator()
        members = ("99-output-ztp/current-release.json", "99-output-eth/r1/release-manifest.json",
                   "99-output-eth/r1/.published-complete", "99-output-eth/r1/leaf-01.yaml")
        dhcp = tuple(f"99-output-dhcp/{name}" for name in sorted(LOAD._RUNTIME_DHCP_NAMES))
        projects: list[Path] = []

        def existing_project(_argument):
            project = LOAD.HTTP_ROOT / "DAY0-Prepare/demo"
            for name in ("99-output-ztp", "99-output-eth", "99-output-dhcp"):
                (project / name).mkdir()
                (project / name).chmod(0o755)
            projects.append(project)
            return project

        def root_writes(names):
            project = projects[0]
            for name in names:
                path = project / name
                if not path.parent.exists():
                    path.parent.mkdir()
                    path.parent.chmod(0o755)
                    model.own(path.parent, 0, 0)
                path.write_bytes(b"{}\n")
                path.chmod(0o644)
                model.own(path, 0, 0)

        def candidate_dir(project):
            directory = project / "99-output-dhcp/.load-dhcp-candidate-c1"
            directory.mkdir()
            model.own(directory, 0, 0)
            return directory

        candidate = SimpleNamespace(committed=False, directory_synced=True, precommit_check=None)

        def commit(prepared):
            root_writes(members)
            prepared.committed = True
            seen.append(("commit",))

        def publish_dhcp(_project, _directory, _scope):
            root_writes(dhcp)
            seen.append(("dhcp",))

        def monitor(project, **_kwargs):
            seen.append(("monitor",))
            for name in (*members, *dhcp, "99-output-eth/r1", "99-output-ztp", ""):
                at_monitor[name] = model.owner(project / name if name else project)

        report = SimpleNamespace(
            build_report=mock.Mock(return_value={}), prepare_generation_report=mock.Mock(return_value=None),
            commit_prepared_generation_report=mock.Mock(), discard_prepared_generation_report=mock.Mock(),
        )
        with model.active(forbid_path_calls=False):
            result = self.run_load_main(
                self.main_args(deployment_scope="prod", start_ztp_monitor=True,
                               ssh_dir=self.base / "operator-home/.ssh"),
                self.main_inputs(http=True, dhcp=True),
                patches={
                    "resolve_project": mock.Mock(side_effect=existing_project),
                    "_resolve_load_operator": mock.Mock(side_effect=lambda project: L57.represent(project, operator)),
                    "repair_project_permissions": self._recorded_repair(seen),
                    "_create_dhcp_candidate_dir": mock.Mock(side_effect=candidate_dir),
                    "validate_and_publish_release": mock.Mock(return_value={"schema_version": 1, "release_id": "r1"}),
                    "prepare_current_release": mock.Mock(return_value=candidate),
                    "commit_prepared_release": mock.Mock(side_effect=commit),
                    "publish_committed_dhcp_candidate": mock.Mock(side_effect=publish_dhcp),
                    "discard_prepared_release": mock.Mock(),
                    "generation_report": report,
                    "start_ztp_monitor": mock.Mock(side_effect=monitor),
                },
            )
        self.assertEqual(0, result.rc, result.stderr)
        owner = (ME.pw_uid, ME.pw_gid)
        self.assertEqual(set((*members, *dhcp, "99-output-eth/r1", "99-output-ztp", "")), set(at_monitor))
        self.assertEqual({name: owner for name in at_monitor}, at_monitor)
        # one handover between the DHCP publication (after the commit) and the monitor start, outside the
        # receipt window
        handovers = [event for event in seen[seen.index(("dhcp",)):seen.index(("monitor",))]
                     if event[0] == "repair"]
        self.assertEqual([("repair", False)], handovers)

    def test_unfinished_receipt_objects_untouched_by_end_repair(self) -> None:
        # 任务书第 6 条；agentOP 4.4 约束 1、2：load 失败、留下未完成回执由下一次 load 恢复时，load 结束时的改正
        # 不改回执带 ctime 绑定的两类对象（99-output-dhcp 的五个发布文件、发布成链接的项目 *.pub），其余照改。
        model = OwnerModel()
        seen: list = []
        operator = self._main_operator()
        dhcp = tuple(f"99-output-dhcp/{name}" for name in sorted(LOAD._RUNTIME_DHCP_NAMES))
        bound_names = (*dhcp, "mgmt-server.pub", "laptop.pub")
        projects: list[Path] = []

        def existing_project(_argument):
            project = LOAD.HTTP_ROOT / "DAY0-Prepare/demo"
            (project / "99-output-dhcp").mkdir()
            (project / "99-output-dhcp").chmod(0o755)
            # The receipt root exists whenever load holds an A receipt; v3.1.2 BF-9 keeps its restore-pending
            # marker there (guide BF-9: the marker path comes from the project and the selector id only).
            (project / "99-output-ztp/rollback-receipts").mkdir(parents=True)
            for name in bound_names:
                (project / name).write_bytes(b"published by A\n")
                (project / name).chmod(0o644)
            projects.append(project)
            return project

        def root_in_window(*_args, **_kwargs):
            # root writes inside the receipt window (after the capture, before the commit that never comes)
            project = projects[0]
            for name in bound_names:
                (project / name).chmod(0o664)
                model.own(project / name, 0, 0)
            control = project / "99-output-eth/x.yaml"
            control.parent.mkdir()
            control.parent.chmod(0o755)
            control.write_bytes(b"x\n")
            control.chmod(0o664)
            model.own(control.parent, 0, 0)
            model.own(control, 0, 0)
            seen.append(("window",))

        restore = mock.Mock(side_effect=lambda *_args, **_kwargs: seen.append(("restore",)))
        with model.active(forbid_path_calls=False):
            result = self.run_load_main(
                self.main_args(deployment_scope="prod", ssh_dir=self.base / "operator-home/.ssh"),
                self.main_inputs(http=False, dhcp=False),
                patches={
                    "resolve_project": mock.Mock(side_effect=existing_project),
                    "_resolve_load_operator": mock.Mock(side_effect=lambda project: L57.represent(project, operator)),
                    "repair_project_permissions": self._recorded_repair(seen),
                    "ensure_previous_generation_frozen": mock.Mock(return_value="generations/" + "a" * 20),
                    "prepare_active_runtime_rollback_receipt": mock.Mock(return_value=self.base / "receipt"),
                    "restore_runtime_rollback_receipt": restore,
                    "activate_project": mock.Mock(side_effect=root_in_window),
                    "generate_configs": mock.Mock(side_effect=LOAD.LoadError("fixture failure before the commit")),
                },
            )
        self.assertEqual(1, result.rc)
        self.assertIn("fixture failure before the commit", result.stderr)
        window = seen.index(("window",))
        end = [event for event in seen[window:] if event[0] == "repair"]
        self.assertEqual([("repair", True)], end)
        self.assertLess(seen.index(("restore",)), seen.index(end[0], window))
        project = projects[0]
        for name in bound_names:
            self.assertEqual(((0, 0), 0o664), (model.owner(project / name), mode(project / name)), name)
        control = project / "99-output-eth/x.yaml"
        self.assertEqual(((ME.pw_uid, ME.pw_gid), 0o644), (model.owner(control), mode(control)))

    def test_supervisor_load_never_repairs_permissions(self) -> None:
        # 任务书第 4 条与「测试」节：Docker（supervisor 后端）与 v3.1.1 逐字相同：改正函数不被调用，没有任何
        # fchown、fchmod（开发计划 :112，owner 2026-11-06「冻结 Docker 的功能」）。
        model = OwnerModel()
        wrapped = mock.Mock(wraps=REPAIR)
        resolve = mock.Mock(side_effect=AssertionError("Docker keeps the root authority"))
        loose: list[Path] = []

        def private_project(_argument):
            project = LOAD.HTTP_ROOT / "DAY0-Prepare/demo"
            project.chmod(0o700)
            path = project / "a.csv"
            path.write_bytes(b"x\n")
            path.chmod(0o666)
            loose.append(path)
            return project

        with mock.patch.dict(os.environ, {"HOME": "/root"}), model.active(forbid_path_calls=False):
            result = self.run_load_main(
                self.main_args(ssh_dir=None, deployment_scope="prod"),
                self.main_inputs(http=True, dhcp=False), backend="supervisor",
                patches={"repair_project_permissions": wrapped, "_resolve_load_operator": resolve,
                         "resolve_project": mock.Mock(side_effect=private_project)},
            )
        self.assertEqual(0, result.rc, result.stderr)
        wrapped.assert_not_called()
        resolve.assert_not_called()
        self.assertEqual(([], []), (model.chowns, model.chmods))
        self.assertEqual((0o700, 0o666), (mode(result.project), mode(loose[0])))
        self.assertNotIn("[PERM]", result.stdout)


class H4LoadLatePlacementTests(M3.SystemdLoadMainFixture, unittest.TestCase):
    """R-004 / WP-2: the real LOAD finally orders the final repair, H4 and unlock."""

    load_module = LOAD

    def _h4_harness(self, outcome, events, *, fixture=True, host_role="management-server",
                    host_os="Linux", backend="systemd", dry_run=False, container=False,
                    serving_checkpoint=None, start_flag=None, service_tty=False,
                    selection_fixture=None, input_flags=None):
        import fcntl
        from test_cases.native_cpld_physical_io import owned_test_root
        from tools import etc_hosts, h4_host_role

        parent = owned_test_root()
        holder = tempfile.TemporaryDirectory(prefix="h4-load-order-", dir=parent)
        self.addCleanup(holder.cleanup)
        sandbox = Path(holder.name)
        self.assertEqual((parent, sandbox), (sandbox.parent, sandbox.resolve(strict=True)))
        self.assertEqual((os.geteuid(), 0o700), (sandbox.lstat().st_uid, mode(sandbox)))
        fixture_root = owned_fixture_root = sandbox
        invalid_fixture = outcome in {"fixture-0755", "fixture-symlink"}
        if invalid_fixture:
            owned_fixture_root = sandbox / "actual-fixture"
            owned_fixture_root.mkdir(mode=0o700)
            fixture_root = owned_fixture_root
            if outcome == "fixture-0755":
                fixture_root.chmod(0o755)
                self.assertEqual((os.geteuid(), 0o755), (fixture_root.lstat().st_uid, mode(fixture_root)))
            else:
                fixture_root = sandbox / "fixture-alias"
                fixture_root.symlink_to(owned_fixture_root, target_is_directory=True)
                self.assertTrue(fixture_root.is_symlink())
                self.assertEqual(owned_fixture_root, fixture_root.resolve(strict=True))
        target = owned_fixture_root / "synthetic.hosts"
        original_hosts = b"127.0.0.1 localhost\n"
        if outcome == "ordinary-updated":
            original_hosts += (b"# local inventory: keep spacing  \n"
                               b"198.51.100.10\tbackup.local backup  # administrator entry\n")
        writes_owned_target = outcome in {"ordinary-updated", "unlock-raises"}
        with os.fdopen(os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "wb") as handle:
            handle.write(original_hosts)
        lock_path = sandbox / "mock-deployment-lock"
        with lock_path.open("xb"):
            pass
        lock = os.open(lock_path, os.O_RDONLY | os.O_NOFOLLOW)
        self.addCleanup(os.close, lock)
        state = SimpleNamespace(held=False, repairs=0)
        serving = serving_checkpoint is not None
        inputs = self.main_inputs(http=serving, dhcp=False)
        raw_csv = (b"hostname,type,eth0_ip\n"
                   b"leaf-a.lab.example.test,eth,192.0.2.41/24\n"
                   b"ufm-a.lab.example.test,server_ufm,192.0.2.52\n")
        expected_rows = (
            ("leaf-a.lab.example.test", "192.0.2.41/24"),
            ("ufm-a.lab.example.test", "192.0.2.52"),
        )
        expected_names = frozenset(name for name, _address in expected_rows)
        release = {"schema_version": 1, "release_id": "h4-synthetic"}
        candidate = SimpleNamespace(committed=False, directory_synced=True)
        prepare_parent, commit_parent = LOAD.prepare_current_release, LOAD.commit_prepared_release

        def forbid(*_args, **_kwargs):
            self.fail("H4 LOAD order fixture reached a real process, system target or kernel lock probe")

        def resolve_project(argument):
            self.assertEqual(argument, "demo")
            project = LOAD.HTTP_ROOT / "DAY0-Prepare/demo"
            self.assertTrue(project.is_relative_to(fixture_root))
            canonical_project = project.resolve(strict=True)
            self.assertEqual(owned_fixture_root / project.relative_to(fixture_root), canonical_project)
            self.assertTrue(canonical_project.is_relative_to(sandbox))
            project.chmod(0o700)
            inputs.devices_file = project / "02-devices_config.csv"
            if outcome == "master-alias":
                same_bytes = sandbox / "same-bytes-not-the-master.csv"
                same_bytes.write_bytes(raw_csv)
                inputs.devices_file.symlink_to(same_bytes)
            else:
                inputs.devices_file.write_bytes(raw_csv)
            inputs.source_identities["devices"] = hashlib.sha256(raw_csv).hexdigest()
            return project

        def acquire(*, exclusive=True):
            self.assertTrue(exclusive)
            self.assertFalse(state.held)
            if serving:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            state.held = True
            return lock

        def require_lock(descriptor):
            self.assertEqual(descriptor, lock)
            self.assertTrue(state.held)
            metadata = os.fstat(lock)
            self.assertEqual((metadata.st_dev, metadata.st_ino), key(lock_path))

        def verify_lock(descriptor):
            require_lock(descriptor)
            if invalid_fixture:
                events.append(("lock-recheck", descriptor))
            if outcome == "lock-refuses":
                raise LOAD.LoadError("synthetic H4 deployment lock proof refusal")

        def unlock(descriptor):
            if descriptor is None:
                self.assertFalse(state.held)
                events.append(("unlock", None))
                return
            require_lock(descriptor)
            if serving:
                try:
                    serving_checkpoint("before-unlock", inputs.devices_file.parent)
                finally:
                    fcntl.flock(descriptor, fcntl.LOCK_UN)
            events.append(("unlock", descriptor))
            state.held = False
            if outcome == "unlock-raises":
                raise LOAD.LoadError("synthetic H4 deployment lock release failure")

        def commit(prepared):
            require_lock(lock)
            self.assertIs(prepared, candidate)
            self.assertFalse(prepared.committed)
            if serving:
                commit_parent(prepared)
            else:
                prepared.committed = True

        def repair(*_args, **_kwargs):
            if dry_run:
                self.assertFalse(state.held)
                return 0
            require_lock(lock)
            state.repairs += 1
            if state.repairs == 3:  # final repeat, after main has chosen a success return
                self.assertTrue(candidate.committed)
                events.append(("final-repair", lock))
                if outcome == "late-repair":
                    raise LOAD.LoadError("synthetic final permission repair failure")
                if outcome == "master-drift":
                    inputs.devices_file.write_bytes(raw_csv + b"other.example.test,eth,192.0.2.53\n")
            return 0

        def write_hosts(hosts_path, *, project, rows, verified_device_names):
            # Record dispatch; only the byte-level checks call the owned writer.
            require_lock(lock)
            self.assertTrue(candidate.committed)
            self.assertEqual(target, hosts_path)
            self.assertEqual("demo", project)
            self.assertEqual(expected_rows, tuple((row["hostname"], row["eth0_ip"]) for row in rows))
            self.assertEqual(expected_names, verified_device_names)
            events.append(("hosts", lock))
            if writes_owned_target or serving:
                # The real writer can only receive the exact owned target.
                status, outcomes = original_writer(
                    target, project=project, rows=rows, verified_device_names=verified_device_names,
                )
                self.assertEqual(status, "updated")
                if serving:
                    serving_checkpoint("hosts-written", inputs.devices_file.parent)
                return status, outcomes
            if outcome == "writer-raises":
                raise OSError("synthetic H4 writer failure")
            if outcome == "writer-refuses":
                return "refused", ()
            return "updated", (("leaf-a.lab.example.test", "added", "added"),
                               ("ufm-a.lab.example.test", "skipped", "existing_ip"))

        reports = SimpleNamespace(
            build_report=mock.Mock(return_value={}),
            prepare_generation_report=mock.Mock(return_value=None),
            discard_prepared_generation_report=mock.Mock(),
        )
        operator = L57.passwd_entry(ME.pw_name, ME.pw_uid, ME.pw_gid, sandbox / "operator-home")
        def record_ok(message):
            if message.startswith("load 流程完成："):
                events.append(("load-success", lock))

        patches = {
            "resolve_project": mock.Mock(side_effect=resolve_project),
            "_resolve_load_operator": mock.Mock(side_effect=lambda project: L57.represent(project, operator)),
            "acquire_deployment_lock": mock.Mock(side_effect=acquire),
            "release_deployment_lock": mock.Mock(side_effect=unlock),
            "_require_runtime_lock_guard": mock.Mock(side_effect=verify_lock),
            "_read_runtime_lock_fdinfo": mock.Mock(side_effect=forbid),
            "_run_subprocess": mock.Mock(side_effect=forbid),
            "start_switch_collection_worker": mock.Mock(),
            "repair_project_permissions": mock.Mock(side_effect=repair),
            "validate_and_publish_release": mock.Mock(return_value=None if dry_run else release),
            "prepare_current_release": mock.Mock(return_value=candidate),
            "commit_prepared_release": mock.Mock(side_effect=commit),
            "discard_prepared_release": mock.Mock(),
            "generation_report": reports,
        }
        if outcome == "unlock-raises":
            patches["ok"] = mock.Mock(side_effect=record_ok)
        if serving:
            # Minimal public DHCP-disabled v2 parent. The original stage/commit code verifies
            # the four real file digests, recomputes the release id, freezes the files, and
            # installs current; the fixture does not manufacture a matching selector.
            def serving_parent(project, validated, **_kwargs):
                import json
                names = {"global":"01-global.yaml", "devices":"02-devices_config.csv",
                         "subnet":"02-dhcp-subnet_config.csv",
                         "p2p": (validated.p2p_file.relative_to(project).as_posix()
                                 if selection_fixture is not None else "fixture-lr.xlsx")}
                for key in ("global","subnet"):
                    leaf = project / names[key]
                    if not leaf.exists():
                        leaf.write_bytes(("public-" + key).encode())
                workbook = project / names["p2p"]
                if not workbook.exists():
                    from openpyxl import Workbook
                    book = Workbook()
                    try:
                        book.active.title = "TAN-Links"
                        book.active.append(["A-Node", "A-Port", "Z-Node", "Z-Port"])
                        book.active.append(["leaf-a", "swp1", "leaf-b", "swp1"])
                        book.save(workbook)
                    finally:
                        book.close()
                if not os.path.lexists(project / "p2p.xlsx"):
                    (project / "p2p.xlsx").symlink_to(names["p2p"])
                hashes = {key: hashlib.sha256((project/name).read_bytes()).hexdigest() for key,name in names.items()}
                basis = dict(project=project.name,
                             deployment_scope=validated.deployment_scope if selection_fixture else "prod",
                             switch_scope=validated.switch_scope if selection_fixture else "all", inputs=hashes,
                             input_sources={"p2p":{"path":names["p2p"], "sha256":hashes["p2p"]}},
                             components={}, inventory=[], dhcp_status="disabled")
                rid = hashlib.sha256(json.dumps(basis, ensure_ascii=False, sort_keys=True,
                                                separators=(",", ":")).encode()).hexdigest()[:20]
                return dict(basis, input_paths=names, schema_version=2, release_id=rid, validation="passed")
            def prepare_serving(project, parent, **options):
                nonlocal candidate
                candidate = prepare_parent(project,parent,**options)
                return candidate
            patches["validate_and_publish_release"] = mock.Mock(side_effect=serving_parent)
            patches["prepare_current_release"] = mock.Mock(side_effect=prepare_serving)
            def start_services(start_inputs, _images, dry_run, **kwargs):
                require_lock(lock)
                self.assertTrue(candidate.committed)
                self.assertTrue(start_inputs.settings.http_enabled)
                self.assertFalse(dry_run)
                self.assertIs(type(kwargs["runtime_backend"]), LOAD.SystemdRuntimeBackend)
                events.append(("start-services", lock))
                serving_checkpoint("start-services", inputs.devices_file.parent)

            patches["start_services"] = mock.Mock(side_effect=start_services)
            if selection_fixture is not None:
                patches["validate_inputs"] = selection_fixture(inputs)
        if host_os != "Linux":
            patches["runtime_os"] = mock.Mock(return_value=host_os)
        if backend == "lookalike":
            patches["service_runtime_backend"] = mock.Mock(return_value=SimpleNamespace(name="systemd"))
        with ExitStack() as scope:
            if serving:
                from tools import load_record_store
                scope.enter_context(mock.patch.dict(sys.modules, {"load_record_store": load_record_store}))
                scope.enter_context(mock.patch.object(load_record_store, "RECORD_UID", os.geteuid()))
            # The real installed LOAD adds tools/ (not the repo root) to sys.path.
            scope.enter_context(mock.patch.dict(sys.modules, {"etc_hosts":etc_hosts,"h4_host_role":h4_host_role}))
            capture = scope.enter_context(mock.patch.object(h4_host_role, "capture_administrator_native_management_declaration", return_value=None))
            recheck = scope.enter_context(mock.patch.object(h4_host_role, "administrator_native_management_declaration_is_current", return_value=False))
            scope.enter_context(mock.patch.object(LOAD, "_h4_load_outside_container", return_value=not container))
            def fixed_target(**kwargs):
                self.assertFalse(fixture)
                self.assertEqual(host_role, "management-server")
                self.assertFalse(container)
                self.assertTrue(candidate.committed)
                return write_hosts(target, **kwargs)
            scope.enter_context(mock.patch.object(etc_hosts, "update_native_hosts_with_outcomes", side_effect=fixed_target))
            # M3 allocates its customary private LOAD tree beneath this verified root.
            scope.enter_context(mock.patch.object(M3.tempfile, "tempdir", str(fixture_root)))
            scope.enter_context(mock.patch.object(subprocess, "Popen", side_effect=forbid))
            scope.enter_context(mock.patch.object(socket, "socket", side_effect=forbid))
            for name in ("system", "execve", "execvp"):
                scope.enter_context(mock.patch.object(os, name, side_effect=forbid))
            original_writer = etc_hosts.update_managed_hosts_with_outcomes
            # Cover both the module call and any exact already-bound import of its function.
            for name, value in tuple(vars(LOAD).items()):
                if value is original_writer:
                    scope.enter_context(mock.patch.object(LOAD, name, side_effect=write_hosts))
            scope.enter_context(mock.patch.object(etc_hosts, "update_managed_hosts_with_outcomes",
                                                  side_effect=write_hosts))
            scope.enter_context(mock.patch.object(etc_hosts, "update_managed_hosts", side_effect=forbid))
            # The new inventory reader may legitimately use its own held-parent
            # path; disallow the actual writer transaction rather than that shared primitive.
            if writes_owned_target or serving:
                private_write = etc_hosts._update_managed_hosts

                def owned_write(path, *args, **kwargs):
                    self.assertEqual(target, path)
                    return private_write(path, *args, **kwargs)

                scope.enter_context(mock.patch.object(etc_hosts, "_update_managed_hosts", side_effect=owned_write))
            else:
                scope.enter_context(mock.patch.object(etc_hosts, "_update_managed_hosts", side_effect=forbid))
            if invalid_fixture:
                def record_unexpected_inventory(*_args, **_kwargs):
                    events.append(("inventory-read", lock))
                    return None  # never actually read any rejected fixture's master

                scope.enter_context(mock.patch.object(etc_hosts, "read_bound_master_inventory",
                                                      side_effect=record_unexpected_inventory))
            real_main = LOAD.main
            parameter = inspect.signature(real_main).parameters.get("_h4_fixture_root")
            if fixture and parameter is not None:
                self.assertEqual(inspect.Parameter.KEYWORD_ONLY, parameter.kind)
                self.assertIsNone(parameter.default)
                scope.enter_context(mock.patch.object(
                    LOAD, "main", side_effect=lambda argv, **opts: real_main(argv, _h4_fixture_root=fixture_root, **opts)))
            # On the unmodified tree run actual main without trying an unknown
            # keyword: causal RED is the missing writer event, not TypeError.
            if not fixture:
                scope.enter_context(mock.patch.dict(os.environ, {"HTTP_H4_FIXTURE_ROOT": str(sandbox)}))
            args = self.main_args(deployment_scope="prod", start_services=serving if start_flag is None else start_flag, dry_run=dry_run,
                                  host_role=host_role,
                                  ssh_dir=(Path("/root/.ssh") if backend == "supervisor"
                                           else sandbox / "operator-home/.ssh"))
            for option, value in (input_flags or {}).items():
                setattr(args, option, value)
            selected_backend = "systemd" if backend == "lookalike" else backend
            if outcome in {"late-repair", "unlock-raises"}:
                diagnostic = ("synthetic final permission repair failure" if outcome == "late-repair"
                              else "synthetic H4 deployment lock release failure")
                with self.assertRaisesRegex(LOAD.LoadError, diagnostic):
                    self.run_load_main(args, inputs, backend=selected_backend, patches=patches)
                result = None
            else:
                result = self.run_load_main(args, inputs, backend=selected_backend, patches=patches, tty=service_tty)
                if selection_fixture is not None:
                    self.assertEqual(0, result.rc, result.stderr)
        capture.assert_not_called()
        recheck.assert_not_called()
        if host_os == "Linux" and not dry_run:
            self.assertTrue(candidate.committed, "must reach the actual final successful transaction phase")
        if host_os == "Linux" and host_role == "management-server" and not dry_run and backend == "systemd":
            self.assertEqual(state.repairs, 3)
        self.assertFalse(state.held, "must end by releasing the exact fixture descriptor")
        if writes_owned_target or serving:
            self.assertEqual(target.read_bytes(), original_hosts + (
                b"# BEGIN http-ztp devices demo\n"
                b"192.0.2.41 leaf-a.lab.example.test leaf-a\n"
                b"192.0.2.52 ufm-a.lab.example.test ufm-a\n"
                b"# END http-ztp devices demo\n"
            ), "retain the original hosts bytes and append exactly the two verified records")
        else:
            self.assertEqual(original_hosts, target.read_bytes(),
                             "the writer recorder never opens the synthetic target")
        return result, lock

    def test_lr_import_attempt_keeps_validated_source_batch_separate_from_output_time(self):
        """WP-14 step 2: naked --import-configs means the chosen source, not the load clock."""
        import json
        from tools import load_record_store

        older, newer = "20220101_010101", "20220202_020202"
        for selector, expected, reject in (("", newer, False), (older, older, False), ("", None, True)):
            with self.subTest(selector=selector, reject=reject):
                def project(_):
                    root = LOAD.HTTP_ROOT / "DAY0-Prepare/demo"
                    for name in (older, newer):
                        (root / "import-configs" / name).mkdir(parents=True)
                    return root

                def preflight(selected, devices):
                    self.assertEqual(devices.parent / "import-configs", selected.root_path)
                    if reject:
                        raise LOAD.LoadError("public import validation refused")
                    # Only the unrelated Cumulus payload validator is a fixture. main uses
                    # the original fd-bound selector and writes the original Native store.
                    return LOAD.ImportedConfigSnapshot(selected.name, (), "0"*64, ())

                stop = mock.Mock(side_effect=LOAD.LoadError("public stop after validated import"))
                with mock.patch.dict(sys.modules, {"load_record_store": load_record_store}), \
                     mock.patch.object(load_record_store, "RECORD_UID", os.geteuid()):
                    result = self.run_load_main(self.main_args(deployment_scope="prod", switch_scope="eth",
                        import_configs=selector), self.main_inputs(http=False, dhcp=False), patches={
                        "resolve_project": project,
                        "_resolve_load_operator": lambda p: SimpleNamespace(refusal=None,
                            banner="public operator", operator=None),
                        "_require_runtime_lock_guard": lambda fd: self.assertEqual(fd, 97),
                        "preflight_import_configs": preflight,
                        "stop_native_ztp_monitors": stop,
                    })
                self.assertEqual(1, result.rc, result.stderr)
                self.assertIn("public import validation refused" if reject else
                              "public stop after validated import", result.stderr)
                self.assertEqual(0 if reject else 1, stop.call_count)
                directory = result.project / "99-output-ztp/load-records"
                ticket, = directory.glob("attempt-*.json")
                row = json.loads(ticket.read_bytes())
                self.assertEqual(("finished", "not_committed"), (row["phase"], row["result"]))
                self.assertFalse((directory / "current_success.json").exists())
                self.assertRegex(row["effective"]["import_output_timestamp"], r"^\d{8}_\d{6}$")
                self.assertEqual(expected, row["effective"].get("import_source_timestamp"))

    def test_lr_native_service_decision_records_its_actual_origin_before_promotion(self):
        """WP-14 steps 2/4: timeout and explicit yes start the same service for different reasons."""
        import json

        # Fixed independent expectations; no product parser or receipt helper calculates these rows.
        cases = (  # flag, tty, readable, reply, expected provenance, expected serving
            (True, False, False, None, "flag", True),
            (False, False, False, None, "non_tty_default", False),
            (False, True, False, None, "timeout_default", True),
            (False, True, True, "yes\n", "answer", True),
            (False, True, True, "no\n", "answer", False),
        )
        for flag, tty, ready, reply, origin, serving in cases:
            with self.subTest(origin=origin, serving=serving):
                events = []
                def wait_for_reply(readers, writers, failures, timeout):
                    self.assertEqual(([LOAD.sys.stdin], [], [], 15), (readers, writers, failures, timeout))
                    return (readers if ready else [], [], [])
                with mock.patch.object(LOAD.select, "select", side_effect=wait_for_reply) as waited, \
                     mock.patch.object(M3._FakeStdin, "readline", return_value=reply) as read:
                    result, _ = self._h4_harness("updated", events, fixture=False,
                        serving_checkpoint=lambda *_: None, start_flag=flag, service_tty=tty)
                self.assertEqual(0, result.rc, result.stderr)
                self.assertEqual(int(tty and not flag), waited.call_count)
                self.assertEqual(int(reply is not None), read.call_count)
                self.assertEqual(serving, any(name == "start-services" for name, _ in events))
                folder = result.project / "99-output-ztp" / "load-records"
                attempt, = folder.glob("attempt-*.json")
                row = json.loads(attempt.read_bytes())
                self.assertEqual("finished", row["phase"])
                self.assertEqual("committed_serving" if serving else "committed_not_started", row["result"])
                success = folder / "current_success.json"
                self.assertEqual(serving, success.exists())
                if serving:
                    self.assertEqual(row, json.loads(success.read_bytes()))
                self.assertEqual(origin, row["effective"].get("service_start_source"))

    def test_lr_native_serving_persists_validated_p2p_and_mini_selection(self):
        import json
        from test_cases.test_p2p_selection_contract import workbook

        name = "Lab P2P_v1.0.xlsx"
        for explicit, mini, transfer, p_origin, expected_mini in (
            (None, None, False, "auto_resolved", {"value": None, "source": "auto_resolved"}),
            (name, "04-air-mini-devices.txt", False, "flag",
             {"value": "04-air-mini-devices.txt", "source": "flag"}),
            (name, "customer.txt", True, "transfer_receipt", {"value": "customer.txt", "source": "flag"}),
            (None, None, True, "transfer_receipt", {"value": None, "source": "auto_resolved"}),
        ):
            with self.subTest(explicit=explicit, mini=mini, transfer=transfer):
                original = LOAD.validate_inputs
                def with_public_inputs(runtime):
                    def validate(project, parsed, **kwargs):
                        book = workbook(project / name)
                        if transfer:
                            (project / "03-selected-p2p.json").write_text(json.dumps({
                                "schema_version": 1, "basename": name,
                                "sha256": hashlib.sha256(book.read_bytes()).hexdigest()}))
                        (project / "02-dhcp-subnet_config.csv").write_text("network\n")
                        (project / "03-air-topology-policy.json").write_text('{"mini_sampling":{}}')
                        (project / "customer.txt").write_text("leaf-a\n")
                        # Real selectors, XLSX/receipt checks, mini resolution and source identities;
                        # unrelated service, network and key preflights stay synthetic.
                        with mock.patch.multiple(LOAD,
                            _load_global_document=lambda *_: {}, load_global=lambda *a, **k: runtime.settings,
                            require_http_project_source_access=lambda *a, **k: None,
                            find_placeholder_password_sections=lambda *a, **k: (),
                            apply_subnet_service_ips=lambda settings, _: settings,
                            validate_subnet_file=lambda *_: None, load_device_types=lambda *a, **k: frozenset({"eth"}),
                            validate_shared_artifact_receipts=lambda *a, **k: None, prepare_pubkeys=lambda *a, **k: ()):
                            return original(project, parsed, **kwargs)
                    return validate
                result, _ = self._h4_harness("updated", [], fixture=False,
                    serving_checkpoint=lambda *_: None, selection_fixture=with_public_inputs,
                    input_flags={"p2p_file": explicit, "mini": mini, "deployment_scope": "air" if mini else "prod"})
                self.assertEqual(0, result.rc, result.stderr)
                folder = result.project / "99-output-ztp" / "load-records"
                attempt, = folder.glob("attempt-*.json")
                row = json.loads(attempt.read_bytes())
                self.assertEqual("committed_serving", row["result"])
                self.assertEqual(row, json.loads((folder / "current_success.json").read_bytes()))
                self.assertEqual(({"value": name, "source": p_origin}, expected_mini),
                                 (row["effective"].get("p2p"), row["effective"].get("mini")))

    def test_lr_native_serving_records_success_after_hosts_before_unlock(self):
        """WP-14 R4-2/3/5/9: explicit Native start; no particular JSON key or filename."""
        import json

        snapshots = {}

        def has_value(node, token):
            if isinstance(node, dict):
                return any(has_value(value, token) for value in node.values())
            if isinstance(node, list):
                return any(has_value(value, token) for value in node)
            return node == token

        def capture(stage, project):
            records = project / "99-output-ztp" / "load-records"
            states = {token: set() for token in ("started", "finished", "committed_serving")}
            states["documents"] = set()
            if os.path.lexists(records):
                self.assertEqual(records, records.resolve(strict=True))
                self.assertTrue(records.is_dir())
                self.assertEqual(0o700, mode(records))
                for folder, dirs, files in os.walk(records, followlinks=False):
                    self.assertFalse(any((Path(folder) / name).is_symlink() for name in dirs))
                    for name in files:
                        path = Path(folder) / name
                        info = path.lstat()
                        self.assertTrue(stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
                        self.assertLessEqual(info.st_size, 65536)
                        self.assertEqual(0o600, stat.S_IMODE(info.st_mode))
                        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as fh:
                            data = fh.read(65537)
                            self.assertLessEqual(len(data), 65536)
                            try:
                                record = json.loads(data)
                            except (ValueError, UnicodeError):
                                continue  # An unrelated bookkeeping file is not a receipt.
                        identity = (path.relative_to(records), hashlib.sha256(data).digest())
                        states["documents"].add(identity)
                        for token in ("started", "finished", "committed_serving"):
                            if has_value(record, token):
                                states[token].add(identity)
            self.assertNotIn(stage, snapshots)
            snapshots[stage] = states

        events = []
        result, lock = self._h4_harness("updated", events, fixture=False, serving_checkpoint=capture)
        self.assertEqual(0, result.rc, result.stderr)
        self.assertEqual([("start-services", lock), ("final-repair", lock),
                          ("hosts", lock), ("unlock", lock)], events)
        self.assertIn("load 流程完成", result.stdout)
        self.assertEqual(["start-services", "hosts-written", "before-unlock"], list(snapshots))
        capture("after-return", result.project)
        output = result.project / "99-output-ztp"
        manifest = (output / "current-release.json").read_bytes()
        rid = json.loads(manifest)["release_id"]
        success = json.loads((output / "load-records/current_success.json").read_bytes())
        self.assertEqual((rid, hashlib.sha256(manifest).hexdigest(), "generations/"+rid),
                         (success["release_id"], success["release_manifest_sha256"], success["selector_target"]))
        self.assertEqual(os.readlink(output / "current"), success["selector_target"])
        self.assertTrue((output / "generations" / rid).is_dir())
        self.assertTrue(snapshots["start-services"]["started"], "locked attempt was not recorded")
        self.assertFalse(snapshots["start-services"]["committed_serving"])
        # The latest-success record may refer to the finished attempt instead of
        # repeating its state. Require a durable-view change, not a file layout.
        self.assertTrue(snapshots["before-unlock"]["documents"]
                        - snapshots["hosts-written"]["documents"])
        self.assertTrue(snapshots["before-unlock"]["committed_serving"])
        self.assertTrue(snapshots["before-unlock"]["finished"])
        self.assertEqual(snapshots["before-unlock"], snapshots["after-return"])
        self.assertIn("[RECEIPT]", result.stdout)

    def test_h4_load_dispatches_once_after_final_repair_before_unlock(self):
        for scenario in ("updated", "writer-refuses", "writer-raises"):
            with self.subTest(scenario=scenario):
                events = []
                result, lock = self._h4_harness(scenario, events)
                self.assertEqual(result.rc, 0, result.stderr)
                self.assertEqual(events, [("final-repair", lock), ("hosts", lock), ("unlock", lock)])
                if scenario != "updated":
                    self.assertRegex(result.stdout + result.stderr,
                                     r"(?im)^(?=.*(?:hosts|\bh4\b))(?=.*(?:refus|fail|失败|拒绝|未更新|未写)).+$")
                else:
                    self.assertRegex(result.stdout + result.stderr,
                                     r"(?im)^(?=.*ufm-a\.lab\.example\.test)(?=.*(?:existing|skip|已有|跳过)).+$")

    def test_h4_load_skips_writer_when_final_repair_fails(self):
        events = []
        _, lock = self._h4_harness("late-repair", events)
        self.assertEqual(events, [("final-repair", lock), ("unlock", lock)])

    def test_h4_ordinary_load_dispatches_only_current_native_role_after_parent_commit(self):
        # WP-2 R-004: ordinary LOAD (no fixture kwarg); real root/hosts are never opened here.
        for container, scenario, writes in ((False,"ordinary-updated",True),(True,"updated",False),
                                            (False,"master-drift",False),(False,"lock-refuses",False),
                                            (False,"writer-raises",True)):
            with self.subTest(container=container,scenario=scenario):
                events=[]
                result,lock=self._h4_harness(scenario,events,fixture=False,container=container)
                self.assertEqual(result.rc,0,result.stderr)
                self.assertEqual(events,[("final-repair",lock)]+([("hosts",lock)] if writes else [])+[("unlock",lock)])
                if scenario=="writer-raises":
                    self.assertRegex(result.stdout+result.stderr,r"(?im)^.*(?:H4|hosts).*(?:failed|未更新|失败).*$")

    def test_h4_native_load_helpers_import_from_installed_tools_without_repository_path(self):
        child = subprocess.run([sys.executable, "-I", "-S", "-B", "-c",
            "import sys;sys.path.insert(0,sys.argv[1]);import etc_hosts,h4_host_role;"
            "assert callable(etc_hosts.update_native_hosts_with_outcomes)"
            " and callable(h4_host_role.capture_administrator_native_management_declaration)",
            str(LOAD.TOOLS_DIR)], cwd="/", env={"PATH":"/usr/bin:/bin"},
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=15)
        self.assertEqual(child.returncode, 0, child.stderr)

    def test_h4_load_default_and_ineligible_callers_never_dispatch(self):
        cases = (
            ("dry-run", {"dry_run": True}, 0),
            ("Linux workstation", {"host_role": "workstation"}, 0),
            ("Darwin management refusal", {"host_os": "Darwin"}, 1),
            ("non-native supervisor", {"backend": "supervisor"}, 0),
            ("name-only backend", {"backend": "lookalike"}, 0),
        )
        for label, options, expected_code in cases:
            with self.subTest(eligibility=label):
                events = []
                result, lock = self._h4_harness("updated", events, **options)
                self.assertEqual(expected_code, result.rc, result.stderr)
                self.assertNotIn(("hosts", lock), events)
                self.assertNotIn("docs/operations/README.md", result.stdout + result.stderr)

    def test_h4_load_refuses_unproven_lock_and_nonexact_master(self):
        for scenario in ("lock-refuses", "master-drift", "master-alias"):
            with self.subTest(authority=scenario):
                events = []
                result, lock = self._h4_harness(scenario, events)
                self.assertEqual(result.rc, 0, result.stderr)
                self.assertEqual(events, [("final-repair", lock), ("unlock", lock)])

    def test_h4_load_rejects_unsafe_fixture_before_lock_recheck_or_master(self):
        for scenario in ("fixture-0755", "fixture-symlink"):
            with self.subTest(fixture=scenario):
                events = []
                result, lock = self._h4_harness(scenario, events)
                self.assertEqual(result.rc, 0, result.stderr)
                self.assertEqual(events, [("final-repair", lock), ("unlock", lock)])

    def test_h4_load_unlock_failure_never_claims_success_or_reverts_owned_write(self):
        events = []
        _, lock = self._h4_harness("unlock-raises", events)
        self.assertEqual(events, [("final-repair", lock), ("hosts", lock), ("unlock", lock)])


if __name__ == "__main__":
    unittest.main()
