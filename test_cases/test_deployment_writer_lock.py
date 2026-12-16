#!/usr/bin/env python3
"""Isolated contracts for remote code-tree deployment writers."""

from __future__ import annotations

import argparse
from contextlib import ExitStack, contextmanager, nullcontext, redirect_stderr, redirect_stdout
import errno
import fcntl
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import pwd
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
from types import SimpleNamespace
from typing import NamedTuple
import unittest
from unittest import mock

from test_cases.public_project_fixture import materialized_public_project


ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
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


SYNC = load_module("deployment_writer_sync", TOOLS / "sync-code.py")
UPLOAD = load_module("deployment_writer_upload", TOOLS / "tar-for-upload.py")
PASSWORD = load_module("deployment_writer_password", TOOLS / "password-update.py")


def unwrap_argparse_hyphenated_words(text: str) -> str:
    """Remove whitespace that argparse inserts after a wrapped ASCII hyphen."""
    return re.sub(
        r"(?<=[A-Za-z])-\r?\n[ \t]+(?=[A-Za-z])", "-", text,
    )


def argparse_option_help(help_text: str, option: str) -> str:
    """Return one complete argparse option block independent of terminal width."""
    match = re.search(
        rf"(?m)^[ \t]+{re.escape(option)}(?:[ \t]|$)", help_text,
    )
    if match is None:
        raise AssertionError(f"missing argparse option block: {option}")
    block = help_text[match.start():].split("\n\n", 1)[0]
    unwrapped = unwrap_argparse_hyphenated_words(block)
    return " ".join(
        line.strip() for line in unwrapped.splitlines()
    )


ETH_LOCAL_HASH = "$6$local-salt$local-cumulus-password-hash"
ETH_REMOTE_HASH = "$6$remote-salt$remote-cumulus-password-hash"
IB_LOCAL_HASH = "$y$j9T$local-ib-salt$local-ib-password-hash"
IB_REMOTE_HASH = "$y$j9T$remote-ib-salt$remote-ib-password-hash"
NVL_LOCAL_HASH = "$y$j9T$local-nvl-salt$local-nvl-password-hash"
NVL_REMOTE_HASH = "$y$j9T$remote-nvl-salt$remote-nvl-password-hash"


def global_yaml(
    *, timezone: str = "Asia/Taipei",
    eth_hash: str = ETH_LOCAL_HASH,
    ib_hash: str = IB_LOCAL_HASH,
    nvl_hash: str = NVL_LOCAL_HASH,
) -> str:
    return f"""schema_version: 2
common:
  switch:
    system:
      date-time:
        timezone: {timezone}
switches:
- eth:
    system:
      aaa:
        user:
          cumulus:
            hashed-password: {eth_hash}
- ib:
    system:
      aaa:
        user:
          admin:
            password: {ib_hash}
      security:
        password-hardening:
          state: disabled
- nvl:
    system:
      aaa:
        user:
          admin:
            password: {nvl_hash}
      security:
        password-hardening:
          state: disabled
"""


def guard_module():
    return load_module(
        "deployment_prewrite_guard_contract",
        TOOLS / "deployment_prewrite_guard.py",
    )


def sync_args(**overrides):
    values = {
        "project": "customer",
        "host": "ubuntu@worker.example",
        "port": 24995,
        "identity": None,
        "remote_root": "/var/www/html",
        "sudo": True,
        "dry_run": False,
        "include_ztp_runtime": False,
        "runtime": "native",
        "deployment_source_manifest_sha256": "a" * 64,
    }
    values.update(overrides)
    return argparse.Namespace(**values)


def upload_args(**overrides):
    values = {
        "project": "customer",
        "host": "ubuntu@worker.example",
        "port": 24995,
        "identity": None,
        "remote_dir": "/tmp",
        "remote_root": "/var/www/html",
        "deploy": False,
        "deploy_uploaded": None,
        "dry_run": False,
        "output": Path("/tmp/customer-upload.tar.gz"),
        "no_sudo": False,
        "transport": "auto",
        "upload_retries": 3,
        "transfer_timeout": 3600,
        "runtime": "native",
        "deployment_guard_source": (
            TOOLS / "deployment_prewrite_guard.py"
        ).read_text(encoding="utf-8"),
        "deployment_source_manifest_sha256": "b" * 64,
    }
    values.update(overrides)
    return argparse.Namespace(**values)


class SyncDeploymentLockTests(unittest.TestCase):
    def test_docker_rsync_uses_root_receiver_without_cross_version_chown_options(self):
        job = SYNC.SyncJob(
            label="code",
            sources=(ROOT / "tools",),
            remote_dir="/var/www/html/tools",
        )

        native = SYNC.rsync_command(job, sync_args(runtime="native", sudo=True))
        docker_sudo = SYNC.rsync_command(
            job, sync_args(runtime="docker", sudo=True),
        )
        docker_root = SYNC.rsync_command(
            job, sync_args(runtime="docker", sudo=False),
        )

        self.assertEqual("-az", native[1])
        self.assertIn("--rsync-path=sudo -n rsync", native)
        self.assertNotIn("--chown=0:0", " ".join(native))
        self.assertNotIn("-rlptDz", native)
        self.assertEqual("-rlptDz", docker_sudo[1])
        self.assertEqual("-rlptDz", docker_root[1])
        self.assertIn("--rsync-path=sudo -n /usr/bin/rsync", docker_sudo)
        self.assertIn("--rsync-path=/usr/bin/rsync", docker_root)
        for command in (docker_sudo, docker_root):
            with self.subTest(command=command):
                rendered = " ".join(command)
                self.assertNotIn("--chown", rendered)
                self.assertNotIn("--usermap", rendered)
                self.assertNotIn("--groupmap", rendered)
                self.assertNotIn("-az", command)
                self.assertNotIn("--owner", command)
                self.assertNotIn("--group", command)

    def test_native_project_jobs_send_no_owner_or_group(self):
        # I-058 (04 Q-021, owner 2026-11-10 chose (b); 问题文档 I-058; v3.1.3 guide 9.2, 9.5 #1): a native sync
        # no longer carries the workstation's owner into the server's project.  rsync(1): -a is -rlptgoD, so a
        # project job keeps r l p t D and sends neither -a nor -o/-g, whether or not the receiver is sudo's root.
        # Guard (TC-REAL-DEPLOYMENT-MATRIX-001, the code-job half of the current contract): code jobs stay -az.
        with tempfile.TemporaryDirectory() as outside, materialized_public_project(
            ROOT, project_parent=Path(outside),
        ) as project:
            # The public fixture copies regular files only; one user input link gives the project-links job
            # (R-014 第 3 条: 02-devices_config.csv, *.pub and ib.csv may be links).
            target = Path(outside) / "ib.csv"
            target.write_text("hostname\n", encoding="utf-8")
            (project / "ib.csv").symlink_to(target)
            with redirect_stdout(io.StringIO()):
                jobs = SYNC.build_jobs(project, "/var/www/html")
            remote_project = f"/var/www/html/DAY0-Prepare/{project.name}"
            project_jobs = [job for job in jobs if job.remote_dir == remote_project]
            self.assertEqual(
                {f"project:{project.name}", f"project-links:{project.name}"},
                {job.label for job in project_jobs},
            )
            code_jobs = [job for job in jobs if job.remote_dir != remote_project]
            self.assertTrue(code_jobs)
            for sudo in (True, False):
                args = sync_args(runtime="native", sudo=sudo)
                for job in project_jobs:
                    with self.subTest(sudo=sudo, job=job.label):
                        command = SYNC.rsync_command(job, args)
                        self.assertRegex(command[1], r"^-[A-Za-z]+$")
                        letters = set(command[1][1:])
                        self.assertEqual(set(), letters & set("aog"), command[1])
                        self.assertLessEqual(set("rlptD"), letters, command[1])
                        rendered = " ".join(command)
                        for option in ("--owner", "--group", "--chown", "--usermap", "--groupmap"):
                            self.assertNotIn(option, rendered)
                for job in code_jobs:
                    with self.subTest(sudo=sudo, job=job.label):
                        self.assertEqual("-az", SYNC.rsync_command(job, args)[1])

    def test_native_new_project_directory_belongs_to_the_ssh_login_identity(self):
        # I-058 (04 Q-021 (b); v3.1.3 guide 9.2, 9.4 #2, 9.5 #2, I058-O2): a project directory the sync creates
        # belongs to the SSH login identity -- under sudo the invoker, SUDO_UID with SUDO_USER's passwd primary
        # group; root logging in is root.  Same rule as the new project of v3.1.2 guide O11 ④ and 问题文档
        # I-006's current identity.  An existing project directory is left alone, no other directory is
        # chowned, --no-sudo needs nothing (the login user creates it), Docker is frozen (I058-O5, http dev
        # 2026-11-09), and a dry-run only says what it would do.
        # The remote command ensure_remote_directories hands to ssh runs here under sh -c, as OpenSSH joins
        # the remote argv with spaces; a recording sudo sets SUDO_USER and SUDO_UID and execs the command, a
        # recording chown only writes its arguments down.
        real_run = subprocess.run
        me = pwd.getpwuid(os.getuid())
        root = pwd.getpwnam("root")
        with tempfile.TemporaryDirectory() as temporary, materialized_public_project(
            ROOT, project_parent=Path(temporary),
        ) as project:
            base = Path(temporary).resolve()

            def run_case(name: str, *, invoker=me, existing: bool = False, **overrides):
                stubs = base / name / "bin"
                stubs.mkdir(parents=True)
                calls = base / name / "chown.calls"
                for stub, text in (
                    ("sudo", "if [ \"$1\" = -n ]; then shift; fi\n"
                             f"SUDO_USER={shlex.quote(invoker.pw_name)}; SUDO_UID={invoker.pw_uid}\n"
                             "export SUDO_USER SUDO_UID\n"
                             "exec \"$@\"\n"),
                    ("chown", f"printf '%s\\t' \"$@\" >> {shlex.quote(str(calls))}\n"
                              f"printf '\\n' >> {shlex.quote(str(calls))}\n"),
                ):
                    (stubs / stub).write_text("#!/bin/sh\n" + text, encoding="utf-8")
                    (stubs / stub).chmod(0o755)
                server = base / name / "server"
                server.mkdir()
                remote_project = server / "DAY0-Prepare" / project.name
                if existing:
                    remote_project.mkdir(parents=True)
                with redirect_stdout(io.StringIO()):
                    jobs = SYNC.build_jobs(project, str(server))
                args = sync_args(remote_root=str(server), **overrides)
                outputs = []

                def remote(command, **_kwargs):
                    remote_argv = command[command.index(args.host) + 1:]
                    completed = real_run(
                        ["/bin/sh", "-c", " ".join(remote_argv)],
                        env={"PATH": f"{stubs}:/usr/bin:/bin", "HOME": str(base)},
                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False,
                    )
                    outputs.append(completed.stdout)
                    return completed

                printed = io.StringIO()
                with mock.patch.object(SYNC.subprocess, "run", side_effect=remote) as ssh, \
                        redirect_stdout(printed):
                    SYNC.ensure_remote_directories(jobs, args)
                recorded = [] if not calls.exists() else [
                    line.split("\t")[:-1] for line in calls.read_text(encoding="utf-8").splitlines()
                ]
                return SimpleNamespace(
                    project=remote_project, jobs=jobs, ssh=ssh, chowns=recorded,
                    remote="".join(outputs), printed=printed.getvalue(),
                )

            for name, invoker in (("by-user", me), ("by-root", root)):
                with self.subTest(case=f"native sudo, new project, {name}"):
                    case = run_case(f"new-{name}", invoker=invoker)
                    self.assertTrue(case.project.is_dir())
                    for job in case.jobs:
                        self.assertTrue(Path(job.remote_dir).is_dir(), job.remote_dir)
                    self.assertEqual(
                        [[f"{invoker.pw_uid}:{invoker.pw_gid}", str(case.project)]], case.chowns,
                    )
                    self.assertEqual(1, case.remote.count("[OWNER]"), case.remote)
            with self.subTest(case="native sudo, existing project"):
                case = run_case("existing", existing=True)
                self.assertEqual([], case.chowns)
                self.assertNotIn("[OWNER]", case.remote)
            with self.subTest(case="native --no-sudo, new project"):
                case = run_case("no-sudo", sudo=False)
                self.assertTrue(case.project.is_dir())
                self.assertEqual([], case.chowns)
            with self.subTest(case="docker sudo, new project"):
                case = run_case("docker", runtime="docker")
                self.assertTrue(case.project.is_dir())
                self.assertEqual([], case.chowns)
            with self.subTest(case="native sudo, dry-run"):
                case = run_case("dry-run", dry_run=True)
                case.ssh.assert_not_called()
                self.assertFalse(case.project.exists())
                self.assertTrue(
                    any(line.startswith("[DRY]") and str(case.project) in line
                        for line in case.printed.splitlines()),
                    case.printed,
                )

    def test_upload_accepts_host_as_second_positional_operand(self):
        positional = UPLOAD.parse_args([
            "customer", "ubuntu@worker.example", "--port", "10518",
        ])
        interspersed = UPLOAD.parse_args([
            "customer", "--port", "10518", "ubuntu@worker.example",
        ])
        option = UPLOAD.parse_args([
            "customer", "--host", "ubuntu@worker.example", "--port", "10518",
        ])
        project_option = UPLOAD.parse_args([
            "--project", "customer", "ubuntu@worker.example", "--port", "10518",
        ])

        for args in (positional, interspersed, option, project_option):
            self.assertEqual("customer", args.project)
            self.assertEqual("ubuntu@worker.example", args.host)
            self.assertEqual(10518, args.port)

        with redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                UPLOAD.parse_args([
                    "customer", "ubuntu@worker.example",
                    "--host", "root@other.example",
                ])

    def test_positional_upload_host_drives_pinned_remote_commands(self):
        args = UPLOAD.parse_args([
            "customer", "ubuntu@worker.example", "--port", "10518",
            "--identity", "/tmp/id_ed25519",
        ])
        command = UPLOAD.recommended_remote_load_command(
            args, Path("/tmp/customer"),
        )
        self.assertEqual("ssh", command[0])
        self.assertIn("10518", command)
        self.assertIn("/tmp/id_ed25519", command)
        self.assertEqual("ubuntu@worker.example", command[-2])
        self.assertIn("11-load.py customer", command[-1])

    def test_sync_payload_covers_every_local_source_manifest_member(self):
        self.assertIsNotNone(shutil.which("rsync"), "rsync is required by sync-code")
        with tempfile.TemporaryDirectory() as temporary, materialized_public_project(
            ROOT, project_parent=Path(temporary),
        ) as project:
            manifest = Path(temporary) / "deployment-source-manifest.json"
            SYNC.project_contract.write_deployment_source_manifest(manifest)
            jobs = SYNC.build_jobs(project, "/var/www/html")
            workspace = next(job for job in jobs if job.label == "workspace files")
            self.assertIn(ROOT / ".dockerignore", workspace.sources)
            self.assertIn(
                ROOT / "requirements-container-top-level.lock",
                workspace.sources,
            )
            self.assertIn(ROOT / "user-manual.html", workspace.sources)
            jobs.append(SYNC.deployment_source_manifest_job(
                manifest, "/var/www/html",
            ))
            transmitted = set()
            for job in jobs:
                command = ["rsync", "-a", "--dry-run", "--out-format=%n"]
                for pattern in job.excludes:
                    command += ["--exclude", pattern]
                command += [
                    os.fspath(source) + ("/" if source.is_dir() else "")
                    for source in job.sources
                ]
                command.append(os.fspath(Path(temporary) / "destination") + "/")
                result = subprocess.run(
                    command, capture_output=True, text=True, check=False,
                )
                self.assertEqual(0, result.returncode, result.stderr)
                prefix = job.remote_dir.removeprefix("/var/www/html").strip("/")
                for raw_name in result.stdout.splitlines():
                    name = raw_name.rstrip("/")
                    if not name:
                        continue
                    transmitted.add("/".join(part for part in (prefix, name) if part))
            authority = json.loads(manifest.read_text(encoding="ascii"))
            required = {record["path"] for record in authority["files"]}
        self.assertTrue(required <= transmitted, sorted(required - transmitted))
        for runtime_path in (
            "ethernet/monitor/cron.lock",
            "monitor/.generate-monitor-html.lock",
            "monitor/status/.switch-collection-cooldown.lock",
            "monitor/status/.yaml-backup-cooldown.lock",
            "ethernet/monitor/eth.csv",
            "infiniband/monitor/ib.csv",
            "nvlink/monitor/nvsw.csv",
            "infiniband/bringup/xdr-upgrade/ib.csv",
            "infiniband/bringup/xdr-initial-setup/ib.csv",
            "infiniband/bringup/ufm-setup-upgrade/ib.csv",
        ):
            with self.subTest(runtime_path=runtime_path):
                self.assertNotIn(runtime_path, transmitted)

    def test_sync_jobs_never_transmit_the_active_project_pointer(self):
        # R-016 §7 (AP.5): sync leaves DAY0-Prepare/activate-project and setup's temporary link
        # on the workstation; it sends DAY0 code, the template and the named project only.
        self.assertIsNotNone(shutil.which("rsync"), "rsync is required by sync-code")
        pointer_names = (
            "DAY0-Prepare/activate-project", "DAY0-Prepare/.activate-project.4242.tmp",
        )
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary).resolve()
            root = base / "http"
            day0 = root / "DAY0-Prepare"
            project = day0 / "customer"
            project.mkdir(parents=True)
            (project / "02-devices_config.csv").write_text(
                "hostname,type\nleaf01,eth\n", encoding="utf-8",
            )
            for directory in SYNC.CODE_DIRECTORIES:
                (root / directory).mkdir(exist_ok=True)
            # Both analyzer directories sync once I-034 lands; build_jobs requires what it syncs.
            (root / "tools/lldp-analyze-tool").mkdir()
            (root / "tools/ibdiagnet-analyze-tool").mkdir()
            (day0 / "template").mkdir()
            (day0 / "template/01-global.yaml").write_text("common: {}\n", encoding="utf-8")
            (day0 / "11-load.py").write_text("# fixture\n", encoding="utf-8")
            (root / "requirements-container-top-level.lock").write_bytes(b"fixture-lock\n")
            for name in pointer_names:
                (root / name).symlink_to(project.name)
            with mock.patch.object(SYNC, "ROOT", root), mock.patch.object(SYNC, "DAY0", day0):
                jobs = SYNC.build_jobs(project, "/var/www/html")
            transmitted = set()
            for index, job in enumerate(jobs):
                command = ["rsync", "-a", "--dry-run", "--out-format=%n"]
                for pattern in job.excludes:
                    command += ["--exclude", pattern]
                command += [
                    os.fspath(source) + ("/" if source.is_dir() else "")
                    for source in job.sources
                ]
                command.append(os.fspath(base / f"destination-{index}") + "/")
                result = subprocess.run(
                    command, capture_output=True, text=True, check=False,
                )
                self.assertEqual(0, result.returncode, result.stderr)
                prefix = job.remote_dir.removeprefix("/var/www/html").strip("/")
                for raw_name in result.stdout.splitlines():
                    name = raw_name.rstrip("/")
                    if name and name != ".":
                        transmitted.add("/".join(part for part in (prefix, name) if part))
        self.assertIn("DAY0-Prepare/11-load.py", transmitted)
        self.assertIn("DAY0-Prepare/template/01-global.yaml", transmitted)
        self.assertIn("DAY0-Prepare/customer/02-devices_config.csv", transmitted)
        for name in pointer_names:
            with self.subTest(pointer=name):
                self.assertFalse(
                    any(item == name or item.startswith(name + "/") for item in transmitted),
                    sorted(transmitted),
                )

    def test_sync_rejects_unsafe_toplevel_lock_before_remote_side_effects(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            outside = base / "outside-lock"
            outside.write_bytes(b"outside sentinel\n")
            sentinel = outside.read_bytes()
            for kind in ("symlink", "hardlink", "empty", "oversize"):
                with self.subTest(kind=kind):
                    root = base / kind
                    day0 = root / "DAY0-Prepare"
                    project = day0 / "project"
                    project.mkdir(parents=True)
                    (project / "02-devices_config.csv").write_text(
                        "hostname\n", encoding="utf-8",
                    )
                    for directory in SYNC.CODE_DIRECTORIES:
                        (root / directory).mkdir(exist_ok=True)
                    # Both synced analyzer directories (I-034), so the run reaches the lock check.
                    (root / "tools/lldp-analyze-tool").mkdir()
                    (root / "tools/ibdiagnet-analyze-tool").mkdir()
                    (day0 / "template").mkdir()
                    lock = root / "requirements-container-top-level.lock"
                    if kind == "symlink":
                        lock.symlink_to(outside)
                    elif kind == "hardlink":
                        os.link(outside, lock)
                    elif kind == "empty":
                        lock.write_bytes(b"")
                    else:
                        lock.write_bytes(b"x" * (64 * 1024 + 1))

                    with (
                        mock.patch.object(SYNC, "ROOT", root),
                        mock.patch.object(SYNC, "DAY0", day0),
                        mock.patch.object(SYNC.shutil, "which", return_value="/bin/tool"),
                        mock.patch.object(
                            SYNC.project_contract,
                            "write_deployment_source_manifest",
                            side_effect=lambda path: Path(path).write_bytes(b"receipt\n"),
                        ),
                        mock.patch.object(
                            SYNC.project_contract,
                            "deployment_prewrite_guard_source",
                            return_value="guard",
                        ),
                        mock.patch.object(
                            SYNC, "load_frozen_password_contract",
                            return_value=SimpleNamespace(),
                        ),
                        mock.patch.object(
                            SYNC,
                            "acquire_remote_deployment_lock",
                            side_effect=RuntimeError(
                                "remote operation must not be reached",
                            ),
                        ) as remote,
                        redirect_stderr(io.StringIO()),
                    ):
                        code = SYNC.main([
                            "--project", "project",
                            "--host", "worker.example",
                            "--dry-run",
                        ])
                    self.assertEqual(1, code)
                    remote.assert_not_called()
                    self.assertEqual(sentinel, outside.read_bytes())

    def test_runtime_selection_defaults_native_and_accepts_docker(self):
        sync_native = SYNC.parse_args([
            "-p", "customer", "--host", "ubuntu@worker.example",
        ])
        sync_docker = SYNC.parse_args([
            "-p", "customer", "--host", "ubuntu@worker.example",
            "--runtime", "docker",
        ])
        upload_native = UPLOAD.parse_args(["-p", "customer", "--dry-run"])
        upload_docker = UPLOAD.parse_args([
            "-p", "customer", "--dry-run", "--runtime", "docker",
        ])
        self.assertEqual("native", sync_native.runtime)
        self.assertEqual("docker", sync_docker.runtime)
        self.assertEqual("native", upload_native.runtime)
        self.assertEqual("docker", upload_docker.runtime)
        with redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                SYNC.parse_args([
                    "-p", "customer", "--host", "ubuntu@worker.example",
                    "--runtime", "docker", "--remote-root", "/srv/http",
                ])
            with self.assertRaises(SystemExit):
                UPLOAD.parse_args([
                    "-p", "customer", "--dry-run", "--runtime", "docker",
                    "--remote-root", "/srv/http",
                ])

    def test_sync_help_routes_source_writes_by_explicit_runtime(self):
        output = io.StringIO()
        with redirect_stdout(output), self.assertRaises(SystemExit) as stopped:
            SYNC.parse_args(["--help"])
        self.assertEqual(0, stopped.exception.code)
        help_text = output.getvalue()
        self.assertIn(
            "Native/systemd：重新执行 DAY0-Prepare/11-load.py", help_text,
        )
        self.assertIn(
            "Docker/Supervisor：source write 后必须执行 infra/docker/deploy.sh deploy",
            help_text,
        )
        self.assertIn("deploy-preloaded <IMAGE_ID>", help_text)
        self.assertIn(
            "load 仅用于没有 source write 且已有运行中的 inactive 控制容器",
            help_text,
        )
        self.assertNotIn("同步后立即到管理服务器重新执行 load", help_text)
        self.assertNotIn("同步后必须立即重新 load", help_text)

        include_option = argparse_option_help(help_text, "--include-ztp-runtime")
        self.assertIn("Native 后续执行 11-load.py", include_option)
        self.assertIn("Docker 后续执行 deploy", include_option)
        self.assertIn("deploy-preloaded", include_option)
        self.assertIn("不能 load", include_option)

        examples = help_text.split("常用示例：", 1)[1]
        logical = examples.replace("\\\n", " ")
        commands = [
            line.strip() for line in logical.splitlines()
            if line.strip().startswith("python3 tools/sync-code.py")
        ]
        self.assertGreaterEqual(len(commands), 4)
        for command in commands:
            with self.subTest(command=command):
                self.assertRegex(
                    command, r"(?:^|\s)--runtime (?:native|docker)(?:\s|$)",
                )
        self.assertTrue(any("--runtime native" in command for command in commands))
        self.assertTrue(any("--runtime docker" in command for command in commands))

    def test_sync_help_contract_is_terminal_width_independent(self):
        for width in ("40", "70", "90", "140", "160"):
            with self.subTest(columns=width), mock.patch.dict(
                os.environ, {"COLUMNS": width}, clear=False,
            ):
                output = io.StringIO()
                with redirect_stdout(output), self.assertRaises(SystemExit) as stopped:
                    SYNC.parse_args(["--help"])
                self.assertEqual(0, stopped.exception.code)
                include_option = argparse_option_help(
                    output.getvalue(), "--include-ztp-runtime",
                )
                self.assertIn("deploy-preloaded", include_option)

    def test_help_wrap_normalizer_does_not_hide_a_same_line_typo(self):
        self.assertEqual(
            "deploy-preloaded",
            unwrap_argparse_hyphenated_words("deploy-\n    preloaded"),
        )
        self.assertEqual(
            "deploy- preloaded",
            unwrap_argparse_hyphenated_words("deploy- preloaded"),
        )

    def test_upload_help_routes_live_tree_through_the_frozen_guard(self):
        help_text = UPLOAD.HELP_EPILOG
        guard_source = (TOOLS / "deployment_prewrite_guard.py").read_text(
            encoding="utf-8"
        )
        self.assertNotIn("校验归档后直接解压即可", help_text)
        self.assertIn("禁止对 live /var/www/html 手工解压", help_text)
        self.assertIn("deployment_prewrite_guard.py", help_text)
        self.assertIn("--runtime docker", help_text)
        self.assertIn("run_locked_archive", guard_source)
        self.assertIn('runtime == "docker"', guard_source)

    def test_explicit_docker_runtime_persists_ownership_without_existing_container(self):
        guard = guard_module()
        with tempfile.TemporaryDirectory() as directory:
            state_root = Path(directory).resolve()
            changed = guard.quiesce_for_source_update(
                Path("/var/www/html"), state_root=state_root,
                which=lambda _name: None, docker_requested=True,
            )
            self.assertTrue(changed)
            owner = json.loads(
                (state_root / "deployment-owner.json").read_text(encoding="utf-8")
            )
            self.assertEqual("docker", owner["runtime"])
            self.assertEqual("/var/www/html", owner["http_root"])
            self.assertTrue((state_root / "rebuild-required.json").is_file())

            with self.assertRaisesRegex(guard.GuardError, "Docker.*unavailable"):
                guard.quiesce_for_source_update(
                    Path("/var/www/html"), state_root=state_root,
                    which=lambda _name: None,
                )

    def test_docker_source_commit_normalizes_exact_manifest_members_before_receipt(self):
        guard = guard_module()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            root = base / "html"
            state = base / "state"
            source = root / "tools/source.py"
            manifest = root / "infra/docker/deployment-source-manifest.json"
            source.parent.mkdir(parents=True)
            manifest.parent.mkdir(parents=True)
            state.mkdir()
            source.write_bytes(b"source\n")
            records = {
                "tools/source.py": {
                    "path": "tools/source.py", "type": "file", "target": None,
                    "sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
                },
            }
            manifest.write_text(json.dumps({
                "schema_version": 1, "files": list(records.values()),
            }) + "\n", encoding="ascii")
            events = []
            with mock.patch.object(
                guard, "_normalize_manifest_tree_ownership_held",
                side_effect=lambda *_args, **kwargs: events.append(
                    ("normalize", kwargs["target_uid"], kwargs["target_gid"])
                ),
            ) as normalize, mock.patch.object(
                guard, "_verify_manifest_tree_held",
                side_effect=lambda *_args, **kwargs: events.append(
                    ("verify", kwargs["required_owner"])
                ),
            ) as verify, mock.patch.object(
                guard, "write_deployment_owner",
                side_effect=lambda *_args, **_kwargs: events.append(("receipt",)),
            ):
                guard._finalize_live_source_update(
                    root, state, {}, docker_managed=True,
                )
            normalize.assert_called_once()
            self.assertEqual(4, verify.call_count)
            self.assertEqual(
                [
                    ("normalize", 0, 0),
                    ("verify", (0, 0)),
                    ("verify", (0, 0)),
                    ("verify", (0, 0)),
                    ("receipt",),
                    ("verify", (0, 0)),
                ],
                events,
            )

    def test_manifest_ownership_normalizer_is_no_follow_and_content_preserving(self):
        guard = guard_module()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve() / "html"
            source = root / "tools/source.py"
            alias = root / "tools/source-link.py"
            manifest = root / "infra/docker/deployment-source-manifest.json"
            source.parent.mkdir(parents=True)
            manifest.parent.mkdir(parents=True)
            source.write_bytes(b"source\n")
            alias.symlink_to("source.py")
            manifest.write_bytes(b"manifest\n")
            records = {
                "tools/source.py": {
                    "path": "tools/source.py", "type": "file", "target": None,
                    "sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
                },
                "tools/source-link.py": {
                    "path": "tools/source-link.py", "type": "symlink",
                    "target": "source.py",
                    "sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
                },
            }
            before = (source.read_bytes(), os.readlink(alias), manifest.read_bytes())
            guard._normalize_manifest_tree_ownership(
                root, records, target_uid=os.getuid(), target_gid=os.getgid(),
            )
            self.assertEqual(
                before, (source.read_bytes(), os.readlink(alias), manifest.read_bytes()),
            )
            alias.unlink()
            alias.symlink_to("../outside")
            with self.assertRaisesRegex(guard.GuardError, "symlink changed"):
                guard._normalize_manifest_tree_ownership(
                    root, records, target_uid=os.getuid(), target_gid=os.getgid(),
                )

    def test_absent_container_with_persistent_docker_owner_stays_docker_managed(self):
        guard = guard_module()
        with tempfile.TemporaryDirectory() as directory:
            state_root = Path(directory).resolve()
            guard.quiesce_for_source_update(
                Path("/var/www/html"), state_root=state_root,
                which=lambda _name: None, docker_requested=True,
            )
            absent = mock.Mock(return_value=SimpleNamespace(
                returncode=1, stdout="", stderr="Error: No such object: http-ztp",
            ))
            self.assertTrue(guard.quiesce_for_source_update(
                Path("/var/www/html"), state_root=state_root,
                runner=absent, which=lambda _name: "/usr/bin/docker",
            ))

    def test_prewrite_guard_stops_exact_labeled_container_before_state_mutation(self):
        guard = guard_module()
        events = []
        inspections = iter((True, False))

        def runner(command, **_kwargs):
            if command[:3] == ["docker", "container", "inspect"]:
                running = next(inspections)
                payload = [{
                    "Id": "a" * 64,
                    "Name": "/http-ztp",
                    "Config": {"Labels": {
                        "com.nvidia.http-ztp.managed": "true",
                        "com.nvidia.http-ztp.http-root": "/var/www/html",
                    }},
                    "Mounts": [{
                        "Type": "bind", "Source": "/var/www/html",
                        "Destination": "/var/www/html", "RW": True,
                    }],
                    "State": {
                        "Running": running, "Restarting": False,
                        "Paused": False, "Status": "running" if running else "exited",
                        "Pid": 321 if running else 0, "Dead": False,
                    },
                }]
                events.append("inspect-running" if running else "inspect-stopped")
                return SimpleNamespace(
                    returncode=0, stdout=json.dumps(payload), stderr="",
                )
            if command[:2] == ["docker", "stop"]:
                self.assertEqual("a" * 64, command[-1])
                events.append("docker-stop")
                return SimpleNamespace(returncode=0, stdout="http-ztp\n", stderr="")
            self.fail(f"unexpected command: {command}")

        with tempfile.TemporaryDirectory() as directory, mock.patch.object(
            guard, "clear_activation_marker",
            side_effect=lambda _path: events.append("clear-activation"),
        ), mock.patch.object(
            guard, "write_rebuild_required",
            side_effect=lambda _path, _reason: events.append("write-rebuild-required"),
        ):
            changed = guard.quiesce_for_source_update(
                Path("/var/www/html"), state_root=Path(directory).resolve(),
                runner=runner, which=lambda _name: "/usr/bin/docker",
            )
        self.assertTrue(changed)
        self.assertEqual(
            ["inspect-running", "docker-stop", "inspect-stopped",
             "clear-activation", "write-rebuild-required"],
            events,
        )

    def test_docker_source_write_contract_requires_redeploy_and_running_load(self):
        """Bind guard quiesce, sync NEXT, and deploy load as one workflow."""
        guard = guard_module()
        inspections = iter((True, False))
        events: list[str] = []

        def runner(command, **_kwargs):
            if command[:3] == ["docker", "container", "inspect"]:
                running = next(inspections)
                payload = [{
                    "Id": "c" * 64,
                    "Name": "/http-ztp",
                    "Config": {"Labels": {
                        "com.nvidia.http-ztp.managed": "true",
                        "com.nvidia.http-ztp.http-root": "/var/www/html",
                    }},
                    "Mounts": [{
                        "Type": "bind", "Source": "/var/www/html",
                        "Destination": "/var/www/html", "RW": True,
                    }],
                    "State": {
                        "Running": running, "Restarting": False,
                        "Paused": False,
                        "Status": "running" if running else "exited",
                        "Pid": 456 if running else 0, "Dead": False,
                    },
                }]
                events.append("inspect-running" if running else "inspect-stopped")
                return SimpleNamespace(
                    returncode=0, stdout=json.dumps(payload), stderr="",
                )
            if command[:2] == ["docker", "stop"]:
                self.assertEqual("c" * 64, command[-1])
                events.append("docker-stop")
                return SimpleNamespace(returncode=0, stdout="http-ztp\n", stderr="")
            self.fail(f"unexpected command: {command}")

        with tempfile.TemporaryDirectory() as directory:
            state_root = Path(directory).resolve()
            changed = guard.quiesce_for_source_update(
                Path("/var/www/html"), state_root=state_root,
                runner=runner, which=lambda _name: "/usr/bin/docker",
            )
            self.assertTrue(changed)
            marker = json.loads(
                (state_root / "rebuild-required.json").read_text(encoding="utf-8")
            )
        self.assertEqual(
            ["inspect-running", "docker-stop", "inspect-stopped"], events,
        )
        self.assertIn("rebuilt http-ztp image", marker["reason"])

        sync_source = (TOOLS / "sync-code.py").read_text(encoding="utf-8")
        next_branch = sync_source.split(
            'print("\\n[OK] " +', 1
        )[1].split("else:", 1)[0]
        self.assertIn("if docker_rebuild_required:", next_branch)
        self.assertIn("./infra/docker/deploy.sh deploy", next_branch)
        self.assertNotIn("./infra/docker/deploy.sh load", next_branch)

        deploy_source = (ROOT / "infra/docker/deploy.sh").read_text(encoding="utf-8")
        owned_function = deploy_source.split("owned_container_id() {", 1)[1].split(
            "container_id_running()", 1
        )[0]
        self.assertIn(
            '[[ "$require_running" == "true" ]] && arguments+=(--require-running)',
            owned_function,
        )
        load_branch = deploy_source.split("  load)", 1)[1].split("    ;;", 1)[0]
        self.assertIn("owned_container_id true true false", load_branch)
        self.assertIn('run_load "$container_id"', load_branch)

    def test_prewrite_guard_failure_prevents_payload_and_state_promotion(self):
        guard = guard_module()
        events = []

        @contextmanager
        def held(_path, **_kwargs):
            events.append("lock-enter")
            try:
                yield 9
            finally:
                events.append("lock-release")

        with mock.patch.object(guard, "safe_lock", side_effect=held), \
                mock.patch.object(
                    guard, "quiesce_for_source_update",
                    side_effect=guard.GuardError("injected docker stop failure"),
                ), mock.patch.object(guard.subprocess, "run") as payload:
            with self.assertRaisesRegex(guard.GuardError, "stop failure"):
                guard.run_locked_payload(
                    Path("/var/www/html/.deployment.lock"),
                    Path("/var/www/html"), "printf payload", protect_docker=True,
                )
        self.assertEqual(["lock-enter", "lock-release"], events)
        payload.assert_not_called()

    def test_prewrite_guard_rejects_wrong_label_without_stopping_or_writing(self):
        guard = guard_module()
        payload = [{
            "Id": "b" * 64,
            "Name": "/http-ztp",
            "Config": {"Labels": {
                "com.nvidia.http-ztp.managed": "false",
                "com.nvidia.http-ztp.http-root": "/var/www/html",
            }},
            "State": {
                "Running": True, "Restarting": False,
                "Paused": False, "Status": "running", "Pid": 321,
                "Dead": False,
            },
        }]
        runner = mock.Mock(return_value=SimpleNamespace(
            returncode=0, stdout=json.dumps(payload), stderr="",
        ))
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(
            guard, "clear_activation_marker",
        ) as clear, mock.patch.object(
            guard, "write_rebuild_required",
        ) as rebuild:
            with self.assertRaisesRegex(guard.GuardError, "label"):
                guard.quiesce_for_source_update(
                    Path("/var/www/html"), state_root=Path(directory),
                    runner=runner, which=lambda _name: "/usr/bin/docker",
                )
        self.assertEqual(1, runner.call_count)
        clear.assert_not_called()
        rebuild.assert_not_called()

    def test_prewrite_guard_requires_exact_readwrite_http_root_bind(self):
        guard = guard_module()
        base = {
            "Id": "c" * 64,
            "Name": "/http-ztp",
            "Config": {"Labels": {
                "com.nvidia.http-ztp.managed": "true",
                "com.nvidia.http-ztp.http-root": "/var/www/html",
            }},
            "State": {
                "Running": False, "Restarting": False, "Paused": False,
                "Status": "exited", "Pid": 0, "Dead": False,
            },
        }
        invalid_mounts = (
            [],
            [{"Type": "bind", "Source": "/srv/http", "Destination": "/var/www/html", "RW": True}],
            [{"Type": "bind", "Source": "/var/www/html", "Destination": "/srv/http", "RW": True}],
            [{"Type": "bind", "Source": "/var/www/html", "Destination": "/var/www/html", "RW": False}],
            [{"Type": "volume", "Source": "/var/www/html", "Destination": "/var/www/html", "RW": True}],
        )
        for mounts in invalid_mounts:
            with self.subTest(mounts=mounts):
                record = {**base, "Mounts": mounts}
                runner = mock.Mock(return_value=SimpleNamespace(
                    returncode=0, stdout=json.dumps([record]), stderr="",
                ))
                with tempfile.TemporaryDirectory() as directory, \
                        self.assertRaisesRegex(guard.GuardError, "bind"):
                    guard.quiesce_for_source_update(
                        Path("/var/www/html"), state_root=Path(directory),
                        runner=runner, which=lambda _name: "/usr/bin/docker",
                    )

    def test_prewrite_guard_is_noop_without_docker_or_managed_container(self):
        guard = guard_module()
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(
            guard, "clear_activation_marker",
        ) as clear, mock.patch.object(
            guard, "write_rebuild_required",
        ) as rebuild:
            self.assertFalse(guard.quiesce_for_source_update(
                Path("/var/www/html"), state_root=Path(directory),
                which=lambda _name: None,
            ))
            absent = mock.Mock(return_value=SimpleNamespace(
                returncode=1, stdout="", stderr="Error: No such object: http-ztp",
            ))
            self.assertFalse(guard.quiesce_for_source_update(
                Path("/var/www/html"), state_root=Path(directory),
                runner=absent, which=lambda _name: "/usr/bin/docker",
            ))
        clear.assert_not_called()
        rebuild.assert_not_called()

    def test_remote_holders_forward_explicit_runtime_contract(self):
        sync = SYNC.remote_deployment_lock_command(sync_args(runtime="docker"))
        self.assertIn("--runtime docker", sync[-1])
        payload = UPLOAD.deployment_payload_command(
            upload_args(runtime="docker"), "/tmp/customer-upload.tar.gz",
            "a" * 64,
        )
        self.assertIn("--runtime docker", payload)

    def test_embedded_guard_is_single_fd_frozen_and_bound_to_source_manifest(self):
        common = SYNC.project_contract
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            guard = root / "deployment_prewrite_guard.py"
            guard.write_text("print('approved guard')\n", encoding="utf-8")
            manifest = root / "deployment-source-manifest.json"
            manifest.write_text(json.dumps({
                "schema_version": 1,
                "files": [{
                    "path": "tools/deployment_prewrite_guard.py",
                    "type": "file", "target": None,
                    "sha256": hashlib.sha256(guard.read_bytes()).hexdigest(),
                }],
            }) + "\n", encoding="ascii")
            with mock.patch.object(common, "DEPLOYMENT_PREWRITE_GUARD", guard):
                frozen = common.deployment_prewrite_guard_source(manifest)
                self.assertEqual("print('approved guard')\n", frozen)
                guard.write_text("print('changed guard')\n", encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "changed"):
                    common.deployment_prewrite_guard_source(manifest)

    def test_project_rsync_excludes_global_for_dedicated_merge(self):
        with tempfile.TemporaryDirectory() as temporary, materialized_public_project(
            ROOT, project_parent=Path(temporary),
        ) as project:
            project_job = next(
                job for job in SYNC.build_jobs(project, "/var/www/html")
                if job.label == f"project:{project.name}"
            )
            self.assertIn("/01-global.yaml", project_job.excludes)

    def test_global_plan_preserves_only_remote_password_hashes(self):
        local = global_yaml(timezone="Asia/Taipei").encode()
        remote = global_yaml(
            timezone="UTC", eth_hash=ETH_REMOTE_HASH,
            ib_hash=IB_REMOTE_HASH, nvl_hash=NVL_REMOTE_HASH,
        ).encode()
        plan = SYNC.build_global_sync_plan(
            local, remote, password_contract=PASSWORD,
        )
        candidate = plan.candidate_bytes.decode()
        self.assertEqual("merge-local-preserve-remote-passwords", plan.action)
        self.assertIn("timezone: Asia/Taipei", candidate)
        self.assertNotIn("timezone: UTC", candidate)
        self.assertEqual(
            {
                "eth": ETH_REMOTE_HASH,
                "ib": IB_REMOTE_HASH,
                "nvl": NVL_REMOTE_HASH,
            },
            PASSWORD.extract_password_hashes(
                candidate, sections=("eth", "ib", "nvl"),
            ),
        )

    def test_password_only_remote_drift_is_a_true_noop(self):
        local = global_yaml().encode()
        remote = global_yaml(
            eth_hash=ETH_REMOTE_HASH,
            ib_hash=IB_REMOTE_HASH,
            nvl_hash=NVL_REMOTE_HASH,
        ).encode()
        plan = SYNC.build_global_sync_plan(
            local, remote, password_contract=PASSWORD,
        )
        self.assertEqual("identical-after-password-preservation", plan.action)
        self.assertEqual(remote, plan.candidate_bytes)
        self.assertFalse(plan.changed)

    def test_missing_remote_global_initializes_from_valid_local(self):
        local = global_yaml().encode()
        plan = SYNC.build_global_sync_plan(
            local, None, password_contract=PASSWORD,
        )
        self.assertEqual("initialize-remote", plan.action)
        self.assertEqual(local, plan.candidate_bytes)
        self.assertTrue(plan.changed)

    def test_malformed_remote_password_fails_before_any_write(self):
        remote = global_yaml(eth_hash="not-a-crypt-hash").encode()
        with self.assertRaisesRegex(PASSWORD.PasswordUpdateError, "eth.*合法"):
            SYNC.build_global_sync_plan(
                global_yaml().encode(), remote, password_contract=PASSWORD,
            )

    def test_password_update_to_sync_workflow_preserves_vm_rotation(self):
        with tempfile.TemporaryDirectory() as directory:
            remote_global = Path(directory) / "01-global.yaml"
            remote_global.write_text(global_yaml(timezone="UTC"), encoding="utf-8")
            PASSWORD.update_global_file(
                remote_global,
                {
                    "eth": ETH_REMOTE_HASH,
                    "ib": IB_REMOTE_HASH,
                    "nvl": NVL_REMOTE_HASH,
                },
                sections=("eth", "ib", "nvl"), dry_run=False,
            )
            plan = SYNC.build_global_sync_plan(
                global_yaml(timezone="Asia/Taipei").encode(),
                remote_global.read_bytes(), password_contract=PASSWORD,
            )
        candidate = plan.candidate_bytes.decode("utf-8")
        self.assertIn("timezone: Asia/Taipei", candidate)
        self.assertEqual(
            {
                "eth": ETH_REMOTE_HASH,
                "ib": IB_REMOTE_HASH,
                "nvl": NVL_REMOTE_HASH,
            },
            PASSWORD.extract_password_hashes(
                candidate, sections=("eth", "ib", "nvl"),
            ),
        )

    def test_remote_global_atomic_commit_is_cas_bound_and_symlink_safe(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            remote_project = root / "DAY0-Prepare/customer"
            remote_project.mkdir(parents=True)
            remote_global = remote_project / "01-global.yaml"
            original = global_yaml(timezone="UTC").encode()
            candidate = global_yaml(timezone="Asia/Taipei").encode()
            remote_global.write_bytes(original)
            original_sha = hashlib.sha256(original).hexdigest()
            candidate_sha = hashlib.sha256(candidate).hexdigest()
            args = sync_args(remote_root=str(root), sudo=False)
            project = Path("/local/customer")

            probe = shlex.split(
                SYNC.remote_global_snapshot_command(project, args)[-1]
            )
            before = subprocess.run(
                probe, check=False, text=True,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            self.assertEqual(0, before.returncode, before.stderr)
            snapshot = json.loads(before.stdout)
            self.assertEqual(original_sha, snapshot["sha256"])

            commit = shlex.split(
                SYNC.remote_global_commit_command(
                    project, args, original_sha, candidate_sha,
                )[-1]
            )
            committed = subprocess.run(
                commit, input=candidate, check=False,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            self.assertEqual(0, committed.returncode, committed.stderr)
            self.assertEqual(candidate, remote_global.read_bytes())
            self.assertEqual(candidate_sha, committed.stdout.decode().strip())

            raced = global_yaml(timezone="Europe/London").encode()
            remote_global.write_bytes(raced)
            rejected = subprocess.run(
                commit, input=candidate, check=False,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            self.assertNotEqual(0, rejected.returncode)
            self.assertEqual(raced, remote_global.read_bytes())

            outside = root / "outside-global"
            outside.write_bytes(original)
            remote_global.unlink()
            remote_global.symlink_to(outside)
            symlink_rejected = subprocess.run(
                commit, input=candidate, check=False,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            self.assertNotEqual(0, symlink_rejected.returncode)
            self.assertEqual(original, outside.read_bytes())

    def test_rsync_preview_returns_every_changed_job_in_original_order(self):
        jobs = [
            SYNC.SyncJob("one", (Path("/one"),), "/remote/one"),
            SYNC.SyncJob("two", (Path("/two"),), "/remote/two"),
            SYNC.SyncJob("three", (Path("/three"),), "/remote/three"),
        ]
        results = iter((
            SimpleNamespace(returncode=0, stdout="", stderr=""),
            SimpleNamespace(returncode=0, stdout=">f.st......|changed.py\n", stderr=""),
            SimpleNamespace(returncode=0, stdout=">f.st......|also-changed.py\n", stderr=""),
        ))
        with mock.patch.object(SYNC.subprocess, "run", side_effect=lambda *_a, **_k: next(results)) as run:
            changed = SYNC.sync_jobs_have_changes(jobs, sync_args())
        self.assertEqual((jobs[1], jobs[2]), changed)
        self.assertEqual(3, run.call_count)

    def test_remote_holder_uses_same_nonblocking_flock_as_load(self):
        command = SYNC.remote_deployment_lock_command(sync_args())
        self.assertEqual("ssh", command[0])
        self.assertIn("ServerAliveInterval=15", command)
        remote = shlex.split(command[-1])
        self.assertEqual(["sudo", "-n", "python3", "-c"], remote[:4])
        self.assertLess(len(command[-1].encode("utf-8")), 4096)
        self.assertNotIn("def safe_lock", command[-1])
        self.assertIn("--holder", remote)
        self.assertEqual(
            "/var/www/html/.deployment.lock",
            remote[remote.index("--lock") + 1],
        )
        self.assertEqual("/var/www/html", remote[remote.index("--root") + 1])

    def test_large_guard_holder_bootstrap_preserves_runtime_stdin_handshake(self):
        source = (
            "import sys\n"
            "print('HOLDER_READY', flush=True)\n"
            "print('ECHO:' + sys.stdin.readline().strip(), flush=True)\n"
            + "# padding\n" * 14000
        )
        self.assertGreater(len(source.encode("utf-8")), 131072)
        argv = SYNC.project_contract.remote_lock_holder_argv(
            "/tmp/guard.lock", http_root="/tmp", use_sudo=False,
            guard_source=source, source_manifest_sha256="b" * 64,
        )
        self.assertLess(len(shlex.join(argv).encode("utf-8")), 4096)
        self.assertNotIn(source, shlex.join(argv))
        with subprocess.Popen(
            ["sh", "-c", shlex.join(argv)], stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        ) as process:
            SYNC._send_guard_source_preamble(process, source, timeout=10)
            self.assertEqual("HOLDER_READY\n", process.stdout.readline())
            process.stdin.write("HTTP_ZTP_PREWRITE\n")
            process.stdin.flush()
            self.assertEqual("ECHO:HTTP_ZTP_PREWRITE\n", process.stdout.readline())
            process.stdin.close()
            process.stdin = None
            self.assertEqual(0, process.wait(timeout=10), process.stderr.read())

    def test_sync_acquire_sends_large_source_before_real_holder_ready(self):
        source = (TOOLS / "deployment_prewrite_guard.py").read_text(
            encoding="utf-8",
        ) + "\n" + "# transport padding\n" * 8000
        self.assertGreater(len(source.encode("utf-8")), 131072)
        with tempfile.TemporaryDirectory() as directory:
            args = sync_args(
                remote_root=directory, sudo=False,
                deployment_guard_source=source,
                deployment_source_manifest_sha256="b" * 64,
            )
            remote = SYNC.project_contract.remote_lock_holder_argv(
                f"{directory}/.deployment.lock", http_root=directory,
                use_sudo=False, guard_source=source,
                source_manifest_sha256="b" * 64,
            )
            local_shell = ["sh", "-c", shlex.join(remote)]
            with mock.patch.object(
                SYNC, "remote_deployment_lock_command", return_value=local_shell,
            ), redirect_stdout(io.StringIO()):
                lock = SYNC.acquire_remote_deployment_lock(args)
            self.assertIsNotNone(lock)
            self.assertIsNone(lock.process.poll())
            SYNC.release_remote_deployment_lock(lock)
            self.assertEqual(0, lock.process.returncode)

    def test_large_guard_bootstrap_rejects_mismatched_stdin_before_execution(self):
        source = "print('MUST_NOT_EXECUTE')\n" + "# padding\n" * 14000
        argv = SYNC.project_contract.remote_lock_holder_argv(
            "/tmp/guard.lock", http_root="/tmp", use_sudo=False,
            guard_source=source, source_manifest_sha256="b" * 64,
        )
        changed = "x" + source[1:]
        completed = subprocess.run(
            [sys.executable, *argv[1:]], input=changed,
            text=True, capture_output=True, check=False,
        )
        self.assertNotEqual(0, completed.returncode)
        self.assertNotIn("MUST_NOT_EXECUTE", completed.stdout)

        truncated = subprocess.run(
            [sys.executable, *argv[1:]], input=source[:-1],
            text=True, capture_output=True, check=False,
        )
        self.assertNotEqual(0, truncated.returncode)
        self.assertIn("truncated", truncated.stderr)

        with self.assertRaisesRegex(ValueError, "UTF-8"):
            SYNC.project_contract.remote_guard_source_bytes(b"\xff")

    def test_large_guard_shell_bootstrap_does_not_put_source_in_argv(self):
        source = (
            "import sys\n"
            "print('SHELL:' + sys.stdin.readline().strip())\n"
            + "# padding\n" * 14000
        )
        argv = SYNC.project_contract.remote_locked_shell_argv(
            "/tmp/guard.lock", "true", use_sudo=False,
            guard_source=source,
        )
        self.assertLess(len(shlex.join(argv).encode("utf-8")), 4096)
        completed = subprocess.run(
            [sys.executable, *argv[1:]],
            input=source + "remaining stdin\n", text=True,
            capture_output=True, check=False,
        )
        self.assertEqual(0, completed.returncode, completed.stderr)
        self.assertEqual("SHELL:remaining stdin\n", completed.stdout)

    def test_prewrite_timeout_exceeds_bounded_inspect_stop_postinspect_window(self):
        self.assertGreaterEqual(SYNC.DEPLOYMENT_PREWRITE_TIMEOUT, 90)
        self.assertGreater(
            SYNC.DEPLOYMENT_PREWRITE_TIMEOUT, SYNC.DEPLOYMENT_LOCK_TIMEOUT,
        )

    def test_dry_run_never_opens_remote_lock_connection(self):
        with mock.patch.object(SYNC.subprocess, "Popen") as popen, \
                redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            result = SYNC.acquire_remote_deployment_lock(sync_args(dry_run=True))
        self.assertIsNone(result)
        popen.assert_not_called()

    def test_remote_marker_command_survives_openssh_shell_round_trip(self):
        """The command after the SSH host must be one fully quoted string."""
        with tempfile.TemporaryDirectory() as directory:
            args = sync_args(remote_root=directory, sudo=False)
            marker = Path(directory) / ".sync-code-in-progress"
            # Production runs on GNU/Linux; provide the one GNU stat operation
            # used by the guard so this wire-format test is also portable to
            # the macOS development host.
            fake_bin = Path(directory) / "bin"
            fake_bin.mkdir()
            fake_stat = fake_bin / "stat"
            fake_stat.write_text("#!/bin/sh\nprintf '1\\n'\n", encoding="utf-8")
            fake_stat.chmod(0o755)
            environment = dict(os.environ)
            environment["PATH"] = f"{fake_bin}:{environment.get('PATH', '')}"

            create = SYNC.remote_sync_marker_command(args, present=True)
            self.assertEqual(args.host, create[-2])
            self.assertEqual(len(create), create.index(args.host) + 2)
            create_remote = shlex.split(create[-1])
            self.assertEqual(["sh", "-c"], create_remote[:2])
            self.assertEqual("sync-marker", create_remote[-2])
            self.assertEqual(str(marker), create_remote[-1])
            created = subprocess.run(
                ["sh", "-c", create[-1]], check=False,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                env=environment,
            )
            self.assertEqual(0, created.returncode, created.stderr)
            self.assertTrue(marker.is_file())

            remove = SYNC.remote_sync_marker_command(args, present=False)
            removed = subprocess.run(
                ["sh", "-c", remove[-1]], check=False,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                env=environment,
            )
            self.assertEqual(0, removed.returncode, removed.stderr)
            self.assertFalse(marker.exists())

    def test_main_holds_lock_through_marker_and_prints_docker_redeploy(self):
        events: list[str] = []
        args = sync_args()
        project = Path("/tmp/customer")
        job = SYNC.SyncJob("one", (Path("/tmp/source"),), "/var/www/html/one")
        lock = object()
        plan = SimpleNamespace(
            changed=True,
        )

        with (
            mock.patch.object(SYNC, "parse_args", return_value=args),
            mock.patch.object(SYNC, "validate_args"),
            mock.patch.object(SYNC, "resolve_project", return_value=project),
            mock.patch.object(SYNC, "build_jobs", return_value=[job]),
            mock.patch.multiple(
                SYNC,
                run_predeploy_test_gate=mock.Mock(
                    side_effect=lambda: events.append("gate"),
                ),
                verify_predeploy_test_approval=mock.Mock(
                    side_effect=lambda: events.append("approval:recheck"),
                ),
                load_frozen_password_contract=mock.Mock(
                    side_effect=lambda _path: events.append(
                        "password-contract:frozen"
                    ) or PASSWORD,
                ),
            ),
            mock.patch.object(
                SYNC.project_contract, "write_deployment_source_manifest",
                side_effect=lambda path: (
                    events.append("manifest"),
                    path.write_text('{"schema_version":1,"files":[]}\n', encoding="ascii"),
                )[-1],
            ),
            mock.patch.object(
                SYNC.project_contract, "deployment_prewrite_guard_source",
                side_effect=lambda _path: events.append("guard:frozen") or "# guard\n",
            ),
            mock.patch.object(
                SYNC, "acquire_remote_deployment_lock",
                side_effect=lambda _args: events.append("lock") or lock,
            ),
            mock.patch.object(
                SYNC, "prepare_global_sync",
                side_effect=lambda _project, _args: events.append(
                    "global:preflight"
                ) or plan,
            ),
            mock.patch.object(
                SYNC, "sync_jobs_have_changes",
                side_effect=lambda received, _args: events.append("preview")
                or (received[0],),
            ),
            mock.patch.object(
                SYNC, "remote_management_placeholder_needed", return_value=False,
            ),
            mock.patch.object(
                SYNC, "prepare_remote_source_write",
                side_effect=lambda _lock: events.append("prewrite") or True,
            ),
            mock.patch.object(
                SYNC, "ensure_remote_directories",
                side_effect=lambda _jobs, _args: events.append("directories"),
            ),
            mock.patch.object(
                SYNC, "assert_remote_deployment_lock",
                side_effect=lambda _lock: events.append("held"),
            ),
            mock.patch.multiple(
                SYNC,
                set_remote_sync_marker=mock.Mock(
                    side_effect=lambda _args, *, present: events.append(
                        "marker:on" if present else "marker:off"
                    ),
                ),
                commit_remote_source_write=mock.Mock(
                    side_effect=lambda _lock: events.append("source:commit"),
                ),
            ),
            mock.patch.object(
                SYNC, "run_job",
                side_effect=lambda received, _args: events.append(
                    f"rsync:{received.label}"
                ),
            ),
            mock.patch.object(
                SYNC, "ensure_remote_management_placeholder",
                side_effect=lambda _project, _args: events.append("placeholder"),
            ),
            mock.patch.object(
                SYNC, "commit_remote_global",
                side_effect=lambda _project, _args, received: events.append(
                    "global:commit"
                ) if received is plan else self.fail("wrong global plan"),
            ),
            mock.patch.object(
                SYNC, "release_remote_deployment_lock",
                side_effect=lambda _lock: events.append("unlock"),
            ),
        ):
            output = io.StringIO()
            with redirect_stdout(output):
                result = SYNC.main([])

        self.assertEqual(0, result)
        self.assertEqual(
            [
                "gate", "manifest", "guard:frozen", "password-contract:frozen",
                "approval:recheck", "lock", "held",
                "global:preflight", "held", "preview",
                "held", "prewrite", "held", "directories", "held",
                "marker:on", "held", "rsync:one", "held", "placeholder",
                "held", "global:commit", "held", "source:commit", "unlock",
            ],
            events,
        )
        text = output.getvalue()
        self.assertIn("./infra/docker/deploy.sh deploy", text)
        self.assertIn("rebuild-required", text)
        self.assertNotIn("python3 11-load.py", text)

    def test_remote_source_commit_uses_explicit_holder_acknowledgement(self):
        stdin = io.StringIO()
        stdout = io.StringIO("HTTP_ZTP_COMMIT_READY\n")
        process = mock.Mock(
            stdin=stdin, stdout=stdout, stderr=io.StringIO(), returncode=None,
        )
        process.poll.return_value = None
        lock = SYNC.RemoteDeploymentLock(
            process=process, path="/var/www/html/.deployment.lock",
            docker_managed=True, prewrite_ready=True,
        )
        with mock.patch.object(SYNC.select, "select", return_value=([stdout], [], [])):
            SYNC.commit_remote_source_write(lock)
        self.assertEqual("HTTP_ZTP_COMMIT\n", stdin.getvalue())
        self.assertTrue(lock.source_committed)

    def test_prewrite_holder_and_sync_client_use_one_buffer_safe_frame(self):
        guard = guard_module()
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(
                    guard.sys, "stdin", io.StringIO("HTTP_ZTP_PREWRITE\n"),
                ), mock.patch.object(
                    guard, "quiesce_for_source_update", return_value=True,
                ), mock.patch.object(
                    guard, "begin_source_update", return_value={},
                ), redirect_stdout(io.StringIO()) as holder_output:
            self.assertEqual(0, guard.run_lock_holder(
                Path(directory) / ".deployment.lock",
                Path("/var/www/html"), runtime="docker",
                expected_source_manifest_sha256="a" * 64,
            ))
        holder_lines = holder_output.getvalue().splitlines()
        self.assertEqual(guard.LOCK_READY, holder_lines[0])
        self.assertEqual(
            f"{guard.DOCKER_REBUILD_REQUIRED} {guard.PREWRITE_READY}",
            holder_lines[1],
        )

        stdin = io.StringIO()
        stdout = io.StringIO(holder_lines[1] + "\n")
        process = mock.Mock(
            stdin=stdin, stdout=stdout, stderr=io.StringIO(), returncode=None,
        )
        process.poll.return_value = None
        lock = SYNC.RemoteDeploymentLock(
            process=process, path="/var/www/html/.deployment.lock",
        )
        with mock.patch.object(
            SYNC.select, "select", return_value=([stdout], [], []),
        ) as select_call:
            self.assertTrue(SYNC.prepare_remote_source_write(lock))
        select_call.assert_called_once()
        self.assertEqual("HTTP_ZTP_PREWRITE\n", stdin.getvalue())
        self.assertTrue(lock.prewrite_ready)
        self.assertTrue(lock.docker_managed)

    def _exercise_native_source_provenance_s1(
        self, *, mismatched_body, fail_marker_clear=False, fail_state_dir_fsync=False,
        use_private_sync_producer=False, observe_public_versions=False,
    ):
        guard = guard_module()
        with tempfile.TemporaryDirectory() as directory, ExitStack() as held_fixtures:
            base = Path(directory).resolve(strict=True)
            self.assertEqual(os.geteuid(), base.stat().st_uid)
            self.assertEqual(0o700, stat.S_IMODE(base.stat().st_mode))
            root = base / "html"
            state = base / "state"
            empty_proc = base / "empty-process-observation"
            project = "public-customer"
            (root / "DAY0-Prepare" / project).mkdir(parents=True, mode=0o700)
            state.mkdir(mode=0o700)
            empty_proc.mkdir(mode=0o700)
            lock_path = root / ".deployment.lock"
            lock_path.touch(mode=0o600, exist_ok=False)
            marker = root / ".sync-code-in-progress"
            source = root / "tools/source.py"
            source.parent.mkdir()
            source_bytes = b"# local S1 source fixture\n"
            source.write_bytes(source_bytes)
            manifest = root / "infra/docker/deployment-source-manifest.json"
            manifest.parent.mkdir(parents=True)
            manifest_bytes = (json.dumps({
                "schema_version": 1,
                "files": [{
                    "path": "tools/source.py", "type": "file", "target": None,
                    "sha256": hashlib.sha256(source_bytes).hexdigest(),
                }],
            }, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
            manifest.write_bytes(manifest_bytes)
            manifest_sha256 = hashlib.sha256(manifest_bytes).hexdigest()
            expected_fields = {
                "source_commit": "ab" * 20,
                "source_manifest_sha256": manifest_sha256,
                "release_id": "v3.1.9",
                "project": project,
            }
            expected_body = (json.dumps({
                "schema_version": 1, **expected_fields,
            }, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
            authority = guard._NativeSyncReleaseAuthority(
                carrier_sha256=hashlib.sha256(expected_body).hexdigest(),
                **expected_fields,
            )
            receive_path = base / "received-local-carrier"
            receive_path.touch(mode=0o600, exist_ok=False)
            committed = state / "local-committed-receipt"
            prior = None
            if mismatched_body:
                prior = (json.dumps({
                    "schema_version": 1, **expected_fields, "release_id": "v3.1.8",
                    "source_commit": "cd" * 20,
                }) + "\n").encode("ascii")
                committed.write_bytes(prior)
            received_body = (
                expected_body.replace(b"v3.1.9", b"v3.1.7", 1)
                if mismatched_body else expected_body
            )
            output = io.StringIO()
            prewrite_frames = [
                guard.LOCK_READY,
                f"{guard.NO_MANAGED_DOCKER} {guard.PREWRITE_READY}",
            ]
            marker_events = []
            holder_fd = None
            finalized = False
            published_receipt = None
            clear_failure_injected = False
            clear_failure_message = "injected local S1 marker clear failure"
            state_fsync_failure_injected = False
            state_fsync_failure_message = "injected local S1 post-promotion state directory fsync failure"
            original_safe_lock = guard.safe_lock
            original_finalize = guard.finalize_source_update
            original_publish = guard._publish_local_native_sync_receipt
            original_unlink = guard._safe_unlink
            original_quiesce = guard.quiesce_for_source_update
            original_native_stop = guard.stop_native_ztp_monitors
            original_fsync = guard.os.fsync

            def receipt_bytes():
                return committed.read_bytes() if committed.is_file() else None

            def forbid_process(*_args, **_kwargs):
                self.fail("local S1 must not launch or signal any process")

            if use_private_sync_producer:
                installer = load_module(
                    "private_installed_snapshot_roundtrip", TOOLS / "deploy-upload-archive.py",
                )
                flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
                root_fd = os.open(root, flags)
                held_fixtures.callback(os.close, root_fd)
                state_fd = os.open(state, flags)
                held_fixtures.callback(os.close, state_fd)
                held_root, held_state = os.fstat(root_fd), os.fstat(state_fd)
                self.assertTrue(os.path.samestat(held_root, root.lstat()))
                self.assertTrue(os.path.samestat(held_state, state.lstat()))
                with (
                    mock.patch.object(SYNC.subprocess, "Popen", side_effect=forbid_process),
                    mock.patch.object(SYNC, "run_predeploy_test_gate", side_effect=forbid_process),
                    mock.patch.object(SYNC, "verify_predeploy_test_approval", side_effect=forbid_process),
                ):
                    received_body = SYNC._encode_local_native_sync_carrier(
                        SYNC._NativeSyncCarrierInputs(**expected_fields),
                        frozen_manifest=manifest_bytes,
                    )
                    self.assertIsNone(SYNC._encode_local_native_sync_carrier(
                        SYNC._NativeSyncCarrierInputs(**expected_fields),
                        frozen_manifest=manifest_bytes + b" ",
                    ))
                    self.assertIsNone(SYNC._encode_local_native_sync_carrier(
                        SYNC._NativeSyncCarrierInputs(**{**expected_fields, "source_commit": "ab"}),
                        frozen_manifest=manifest_bytes,
                    ))
                self.assertEqual(
                    expected_body, received_body,
                    "private sync producer must emit the independently expected carrier",
                )

            def observe_real_publish(*args, **kwargs):
                nonlocal published_receipt
                self.assertIsNotNone(holder_fd)
                self.assertTrue(finalized)
                self.assertTrue(marker.is_file())
                promotion = original_publish(*args, **kwargs)
                self.assertEqual(committed.name, promotion.name)
                observed = os.fstat(promotion.descriptor)
                self.assertEqual((observed.st_dev, observed.st_ino), promotion.identity[:2])
                published_receipt = (promotion.name, promotion.identity[:2])
                return promotion

            def read_committed_snapshot():
                self.assertIsNotNone(published_receipt)
                published_name, published_identity = published_receipt
                witness = installer._NativeInstalledProvenanceWitness(
                    root_identity=(held_root.st_dev, held_root.st_ino),
                    state_identity=(held_state.st_dev, held_state.st_ino),
                    receipt_name=published_name, receipt_identity=published_identity,
                    receipt_sha256=authority.carrier_sha256, **expected_fields,
                )
                with mock.patch.object(guard.fcntl, "flock", side_effect=forbid_process):
                    return installer._read_native_installed_source_commit(
                        root_path=root, root_fd=root_fd, state_path=state, state_fd=state_fd,
                        receipt_name=published_name, witness=witness,
                    )

            @contextmanager
            def observe_real_lock(path, **kwargs):
                nonlocal holder_fd
                self.assertEqual(lock_path, path)
                with original_safe_lock(path, **kwargs) as descriptor:
                    holder_fd = descriptor
                    try:
                        yield descriptor
                    finally:
                        holder_fd = None

            def observe_real_finalize(*args, **kwargs):
                nonlocal finalized
                self.assertTrue(marker.is_file())
                self.assertEqual(prior, receipt_bytes())
                self.assertFalse(kwargs["docker_managed"])
                result = original_finalize(*args, **kwargs)
                finalized = True
                return result

            def observe_real_unlink(path, label):
                nonlocal clear_failure_injected
                if path == marker:
                    self.assertIsNotNone(holder_fd)
                    self.assertEqual(lock_path.stat().st_ino, os.fstat(holder_fd).st_ino)
                    if marker.is_file():
                        visible_receipt = receipt_bytes()
                        marker_events.append((finalized, visible_receipt, output.getvalue()))
                        if use_private_sync_producer:
                            self.assertEqual(expected_body, visible_receipt)
                            self.assertIsNone(read_committed_snapshot(), "pending carrier is not committed")
                        if fail_marker_clear and not clear_failure_injected:
                            self.assertTrue(finalized)
                            self.assertIsNotNone(visible_receipt)
                            observed = json.loads(visible_receipt)
                            self.assertEqual(
                                expected_fields, {key: observed[key] for key in expected_fields},
                            )
                            self.assertEqual(prewrite_frames, output.getvalue().splitlines())
                            clear_failure_injected = True
                            raise guard.GuardError(clear_failure_message)
                return original_unlink(path, label)

            def observe_state_dir_fsync(fd):
                nonlocal state_fsync_failure_injected
                held = os.fstat(fd)
                if not state_fsync_failure_injected and stat.S_ISDIR(held.st_mode):
                    named = state.lstat()
                    if (held.st_dev, held.st_ino) == (named.st_dev, named.st_ino):
                        try:
                            published = os.stat(committed.name, dir_fd=fd, follow_symlinks=False)
                        except FileNotFoundError:
                            return original_fsync(fd)
                        self.assertTrue(finalized)
                        self.assertIsNotNone(holder_fd)
                        self.assertEqual(lock_path.stat().st_ino, os.fstat(holder_fd).st_ino)
                        self.assertTrue(marker.is_file())
                        self.assertTrue(stat.S_ISREG(published.st_mode))
                        self.assertEqual((os.geteuid(), 1), (published.st_uid, published.st_nlink))
                        self.assertTrue(os.path.samestat(published, committed.lstat()))
                        observed = json.loads(committed.read_bytes())
                        self.assertEqual(
                            expected_fields, {key: observed[key] for key in expected_fields},
                        )
                        self.assertEqual(prewrite_frames, output.getvalue().splitlines())
                        state_fsync_failure_injected = True
                        raise OSError(errno.EIO, state_fsync_failure_message)
                return original_fsync(fd)

            def local_native_stop(path):
                self.assertEqual(root, path)
                return original_native_stop(path, proc_root=empty_proc, kill=forbid_process)

            def local_runtime_observation(path, **kwargs):
                self.assertEqual(root, path)
                self.assertEqual(state, kwargs["state_root"])
                return original_quiesce(
                    path, runner=forbid_process, which=lambda _name: None, **kwargs,
                )

            test = self

            class LocalFrames(io.StringIO):
                def __iter__(self):
                    test.assertEqual(prewrite_frames, output.getvalue().splitlines())
                    test.assertEqual(prior, receipt_bytes())
                    test.assertFalse(marker.exists())
                    receive_path.write_bytes(received_body)
                    guard._write_sync_marker(marker)
                    return iter((guard.COMMIT_REQUEST + "\n",))

            docker_observation = (
                guard._LocalNativeSyncDockerObservation(False, forbid_process)
                if use_private_sync_producer else None
            )
            status, error = None, None
            with (
                receive_path.open("rb") as held_body,
                mock.patch.object(
                    guard.sys, "stdin", LocalFrames(guard.PREWRITE_REQUEST + "\n"),
                ),
                mock.patch.object(guard, "safe_lock", side_effect=observe_real_lock),
                mock.patch.object(
                    guard, "finalize_source_update", side_effect=observe_real_finalize,
                ),
                mock.patch.object(guard, "_safe_unlink", side_effect=observe_real_unlink),
                (
                    mock.patch.object(
                        guard, "_publish_local_native_sync_receipt", side_effect=observe_real_publish,
                    ) if use_private_sync_producer else nullcontext()
                ),
                mock.patch.object(
                    guard, "quiesce_for_source_update", side_effect=local_runtime_observation,
                ),
                mock.patch.object(
                    guard, "stop_native_ztp_monitors", side_effect=local_native_stop,
                ),
                mock.patch.object(guard.subprocess, "Popen", side_effect=forbid_process),
                mock.patch.object(guard.os, "kill", side_effect=forbid_process),
                (
                    mock.patch.object(guard.os, "fsync", side_effect=observe_state_dir_fsync)
                    if fail_state_dir_fsync else nullcontext()
                ),
                redirect_stdout(output),
            ):
                try:
                    status = guard.run_lock_holder(
                        lock_path, root, runtime="native", state_root=state,
                        expected_source_manifest_sha256=manifest_sha256,
                        _native_release=authority,
                        _native_provenance=guard._NativeSyncProvenanceIO(
                            held_body, committed, docker_observation,
                        ),
                    )
                except guard.GuardError as exc:
                    error = exc
                except OSError as exc:
                    if not fail_state_dir_fsync:
                        raise
                    error = exc

            self.assertEqual(source_bytes, source.read_bytes())
            self.assertEqual(manifest_bytes, manifest.read_bytes())
            if mismatched_body:
                self.assertEqual(
                    ("GuardError", None, prewrite_frames, True, prior),
                    (type(error).__name__, status, output.getvalue().splitlines(),
                     marker.is_file(), receipt_bytes()),
                )
            elif fail_marker_clear:
                self.assertTrue(clear_failure_injected)
                self.assertIsInstance(error, guard.GuardError)
                self.assertIn(clear_failure_message, str(error))
                self.assertIsNone(status)
                self.assertEqual(prewrite_frames, output.getvalue().splitlines())
                marker_status = marker.lstat()
                self.assertTrue(stat.S_ISREG(marker_status.st_mode))
                self.assertEqual((os.geteuid(), 1), (marker_status.st_uid, marker_status.st_nlink))
                self.assertFalse(
                    os.path.lexists(committed), "new receipt remained visible after failed clear",
                )
            elif fail_state_dir_fsync:
                self.assertTrue(state_fsync_failure_injected)
                self.assertIsInstance(error, (OSError, guard.GuardError))
                self.assertIn(state_fsync_failure_message, str(error))
                self.assertIsNone(status)
                self.assertEqual(prewrite_frames, output.getvalue().splitlines())
                marker_status = marker.lstat()
                self.assertTrue(stat.S_ISREG(marker_status.st_mode))
                self.assertEqual((os.geteuid(), 1), (marker_status.st_uid, marker_status.st_nlink))
                self.assertFalse(
                    os.path.lexists(committed), "new receipt remained visible after failed state fsync",
                )
            else:
                self.assertIsNone(error)
                self.assertEqual(0, status)
                self.assertEqual(
                    [*prewrite_frames, guard.COMMIT_READY], output.getvalue().splitlines(),
                )
                self.assertFalse(marker.exists())
                self.assertEqual(1, len(marker_events))
                did_finalize, committed_before_clear, prior_output = marker_events[0]
                self.assertTrue(did_finalize)
                self.assertEqual(prewrite_frames, prior_output.splitlines())
                self.assertIsNotNone(committed_before_clear, "receipt absent at real marker clear")
                receipt_fields = json.loads(committed_before_clear)
                self.assertEqual(
                    expected_fields, {key: receipt_fields[key] for key in expected_fields},
                )
                self.assertEqual(committed_before_clear, receipt_bytes())
                if use_private_sync_producer:
                    self.assertEqual(expected_fields["source_commit"], read_committed_snapshot())
                    if observe_public_versions:
                        self._assert_public_versions_from_private_sync(
                            read_committed_snapshot, marker, expected_fields["source_commit"],
                        )

    def _assert_public_versions_from_private_sync(self, read_witnessed_commit, marker, expected_commit):
        """Exercise real flags while the synthetic committed receipt's FDs are held."""
        initial_path = ROOT / "infiniband/bringup/xdr-initial-setup/initial-setup.py"
        upgrade_path = ROOT / "infiniband/bringup/xdr-upgrade/upgrade.py"

        def forbidden(*args, **kwargs):
            self.fail("version query entered operation, network or writer scope")

        with mock.patch.object(sys, "path", list(sys.path)):
            initial = load_module("h7_owned_initial_version_flag", initial_path)
            upgrade = load_module("h7_owned_upgrade_version_flag", upgrade_path)
            for pathname, module, entry, legacy in (
                (initial_path, initial, initial._guarded_main, "http-v3.1.10"),
                (upgrade_path, upgrade, upgrade.main, "ibsw-upgrade 2026-10-23"),
            ):
                with self.subTest(entry=pathname.name), ExitStack() as isolated:
                    isolated.enter_context(mock.patch.multiple(subprocess, run=forbidden, Popen=forbidden))
                    isolated.enter_context(mock.patch.object(Path, "open", side_effect=forbidden))
                    if module is initial:
                        isolated.enter_context(mock.patch.multiple(
                            initial, _run_as_operator_if_root=forbidden,
                            _runtime_instance_guard=forbidden, _import_tools=forbidden,
                        ))
                    else:
                        isolated.enter_context(mock.patch.object(upgrade, "_runtime_problems", side_effect=forbidden))

                    def run_flag(flag):
                        output, diagnostic = io.StringIO(), io.StringIO()
                        with (mock.patch.object(sys, "argv", [str(pathname), flag]),
                              redirect_stdout(output), redirect_stderr(diagnostic),
                              self.assertRaises(SystemExit) as finished):
                            entry()
                        self.assertEqual(0, finished.exception.code)
                        self.assertEqual("", diagnostic.getvalue())
                        return output.getvalue()

                    self.assertEqual(legacy + "\n", run_flag("--version"))
                    with mock.patch.object(module, "_trusted_native_version_source_commit", create=True,
                                           side_effect=forbidden):
                        self.assertIn("--version", run_flag("--help"))
                    with mock.patch.object(module, "_trusted_native_version_source_commit", create=True,
                                           side_effect=read_witnessed_commit) as witness:
                        marker.touch(mode=0o600, exist_ok=False)
                        try:
                            self.assertEqual(legacy + "\n", run_flag("--version"))
                        finally:
                            marker.unlink()
                        output = run_flag("--version")
                        self.assertTrue(output.startswith(legacy), "the established version prefix changed")
                        claims = re.findall(r"(?<![0-9a-f])[0-9a-f]{40}(?![0-9a-f])", output)
                        self.assertEqual([expected_commit], claims,
                                         "version must report the independently witnessed full source commit")
                        self.assertEqual(2, witness.call_count)

    def test_native_source_provenance_commits_before_real_marker_clear(self):
        self._exercise_native_source_provenance_s1(mismatched_body=False)

    def test_native_source_provenance_mismatch_retains_marker_and_prior_receipt(self):
        self._exercise_native_source_provenance_s1(mismatched_body=True)

    def test_native_source_provenance_marker_clear_failure_leaves_no_new_receipt(self):
        self._exercise_native_source_provenance_s1(mismatched_body=False, fail_marker_clear=True)

    def test_native_source_provenance_state_dir_fsync_failure_leaves_no_new_receipt(self):
        self._exercise_native_source_provenance_s1(
            mismatched_body=False, fail_state_dir_fsync=True,
        )

    def test_private_sync_producer_reaches_held_install_reader_only_after_commit(self):
        self._exercise_native_source_provenance_s1(
            mismatched_body=False, use_private_sync_producer=True,
        )

    def test_private_sync_committed_receipt_reaches_both_public_version_flags(self):
        self._exercise_native_source_provenance_s1(
            mismatched_body=False, use_private_sync_producer=True, observe_public_versions=True,
        )

    def test_native_source_provenance_refuses_effective_docker_before_quiesce(self):
        guard = guard_module()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve(strict=True)
            self.assertEqual(os.geteuid(), base.stat().st_uid)
            root = base / "html"
            state = base / "state"
            project = "public-customer"
            (root / "DAY0-Prepare" / project).mkdir(parents=True, mode=0o700)
            state.mkdir(mode=0o700)
            lock_path = root / ".deployment.lock"
            lock_body = b"owned synthetic existing lock\n"
            lock_path.write_bytes(lock_body)
            lock_identity = lock_path.lstat()

            source = root / "tools/source.py"
            source.parent.mkdir()
            source_bytes = b"# synthetic native source only\n"
            source.write_bytes(source_bytes)
            manifest = root / "infra/docker/deployment-source-manifest.json"
            manifest.parent.mkdir(parents=True)
            manifest_bytes = (json.dumps({
                "schema_version": 1,
                "files": [{
                    "path": "tools/source.py", "type": "file", "target": None,
                    "sha256": hashlib.sha256(source_bytes).hexdigest(),
                }],
            }) + "\n").encode("ascii")
            manifest.write_bytes(manifest_bytes)
            manifest_sha256 = hashlib.sha256(manifest_bytes).hexdigest()
            fields = {
                "source_commit": "ab" * 20, "source_manifest_sha256": manifest_sha256,
                "release_id": "v3.1.9", "project": project,
            }
            received = (json.dumps({"schema_version": 1, **fields}) + "\n").encode("ascii")
            body_path = base / "received-carrier"
            body_path.write_bytes(received)
            authority = guard._NativeSyncReleaseAuthority(
                carrier_sha256=hashlib.sha256(received).hexdigest(), **fields,
            )
            committed = state / "local-committed-receipt"
            marker = root / ".sync-code-in-progress"
            observed = []
            root_name = os.fspath(root)
            container = {
                "Id": "a" * 64,
                "Name": "/http-ztp",
                "Config": {"Labels": {
                    "com.nvidia.http-ztp.managed": "true",
                    "com.nvidia.http-ztp.http-root": root_name,
                }},
                "Mounts": [{
                    "Type": "bind", "Source": root_name, "Destination": root_name, "RW": True,
                }],
                "State": {
                    "Running": True, "Restarting": False, "Paused": False,
                    "Status": "running", "Pid": 321, "Dead": False,
                },
            }
            inspect_argv = ["docker", "container", "inspect", "http-ztp"]

            def observe_container(command, **_options):
                self.assertEqual(inspect_argv, command)
                self.assertEqual([], observed, "classification must be one read-only observation")
                observed.append(command)
                return subprocess.CompletedProcess(
                    command, 0, stdout=json.dumps([container]), stderr="",
                )

            def forbid(operation):
                def unexpected(*_args, **_kwargs):
                    self.fail(f"{operation} attempted before refusing effective Docker")

                return unexpected

            original_fd_open = os.open
            original_stream_open = io.open

            def read_only_fd_open(path, flags, *args, **kwargs):
                if flags & (os.O_RDWR | os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_APPEND):
                    # The holder's existing lock is the only writable open,
                    # and must still name the precreated single owned inode.
                    self.assertEqual(os.fspath(lock_path), os.fspath(path))
                    self.assertIsNone(kwargs.get("dir_fd"))
                    self.assertFalse(flags & (os.O_WRONLY | os.O_TRUNC | os.O_APPEND))
                    self.assertTrue(os.path.samestat(lock_identity, lock_path.lstat()))
                return original_fd_open(path, flags, *args, **kwargs)

            def read_only_stream_open(file, mode="r", *args, **kwargs):
                self.assertFalse(set(mode) & set("wax+"), "state stream write attempted")
                return original_stream_open(file, mode, *args, **kwargs)

            guard_mutations = {
                operation: forbid(operation)
                for operation in (
                    "quiesce_for_source_update", "stop_native_ztp_monitors",
                    "clear_activation_marker", "write_deployment_owner", "write_rebuild_required",
                    "begin_source_update", "finalize_source_update", "_safe_unlink",
                    "_write_sync_marker", "_publish_local_native_sync_receipt",
                )
            }
            os_mutations = {
                operation: forbid(f"os.{operation}")
                for operation in (
                    "write", "unlink", "remove", "rename", "replace", "mkdir", "rmdir",
                    "link", "symlink", "chmod", "fchmod", "chown", "fchown",
                    "utime", "truncate", "ftruncate", "fsync", "kill", "system",
                )
            }
            with (
                body_path.open("rb") as held_body,
                mock.patch.object(guard.sys, "stdin", io.StringIO(guard.PREWRITE_REQUEST + "\n")),
                mock.patch.object(
                    guard, "_validate_container_identity", wraps=guard._validate_container_identity,
                ) as check_identity,
                mock.patch.multiple(guard, **guard_mutations),
                mock.patch.multiple(guard.os, **os_mutations),
                mock.patch.object(guard.os, "open", side_effect=read_only_fd_open),
                mock.patch.object(io, "open", side_effect=read_only_stream_open),
                mock.patch("builtins.open", side_effect=read_only_stream_open),
                mock.patch.object(guard.subprocess, "Popen", side_effect=forbid("subprocess spawn")),
                mock.patch.object(guard.shutil, "which", side_effect=forbid("host CLI lookup")),
                redirect_stdout(io.StringIO()) as output,
            ):
                io_authority = guard._NativeSyncProvenanceIO(
                    held_body, committed,
                    guard._LocalNativeSyncDockerObservation(True, observe_container),
                )
                with self.assertRaisesRegex(guard.GuardError, r"(?i)managed Docker|effective Docker"):
                    guard.run_lock_holder(
                        lock_path, root, runtime="native", state_root=state,
                        expected_source_manifest_sha256=manifest_sha256,
                        _native_release=authority, _native_provenance=io_authority,
                    )

            self.assertEqual([inspect_argv], observed)
            check_identity.assert_called_once_with(container, root)
            self.assertEqual([guard.LOCK_READY], output.getvalue().splitlines())
            self.assertEqual([], list(state.iterdir()))
            self.assertFalse(os.path.lexists(marker))
            self.assertEqual(lock_body, lock_path.read_bytes())
            self.assertTrue(os.path.samestat(lock_identity, lock_path.lstat()))
            self.assertEqual(source_bytes, source.read_bytes())
            self.assertEqual(manifest_bytes, manifest.read_bytes())

    def test_noop_sync_never_requests_prewrite_or_mutates_remote_tree(self):
        args = sync_args()
        project = Path("/tmp/customer")
        job = SYNC.SyncJob("one", (Path("/tmp/source"),), "/var/www/html/one")
        lock = object()
        plan = SimpleNamespace(
            changed=False,
        )
        with (
            mock.patch.object(SYNC, "parse_args", return_value=args),
            mock.patch.object(SYNC, "validate_args"),
            mock.patch.object(SYNC, "resolve_project", return_value=project),
            mock.patch.object(SYNC, "build_jobs", return_value=[job]),
            mock.patch.object(SYNC, "run_predeploy_test_gate"),
            mock.patch.object(SYNC, "verify_predeploy_test_approval"),
            mock.patch.object(
                SYNC, "load_frozen_password_contract", return_value=PASSWORD,
            ),
            mock.patch.object(SYNC, "acquire_remote_deployment_lock", return_value=lock),
            mock.patch.object(SYNC, "assert_remote_deployment_lock"),
            mock.patch.object(SYNC, "prepare_global_sync", return_value=plan),
            mock.patch.object(SYNC, "sync_jobs_have_changes", return_value=()),
            mock.patch.object(
                SYNC, "remote_management_placeholder_needed", return_value=False,
            ),
            mock.patch.object(SYNC, "prepare_remote_source_write") as prewrite,
            mock.patch.object(SYNC, "ensure_remote_directories") as directories,
            mock.patch.object(SYNC, "set_remote_sync_marker") as marker,
            mock.patch.object(SYNC, "run_job") as rsync,
            mock.patch.object(SYNC, "commit_remote_global") as commit,
            mock.patch.object(SYNC, "release_remote_deployment_lock") as release,
            redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()),
        ):
            self.assertEqual(0, SYNC.main([]))
        prewrite.assert_not_called()
        directories.assert_not_called()
        marker.assert_not_called()
        rsync.assert_not_called()
        commit.assert_not_called()
        release.assert_called_once_with(lock)

    def test_global_conflict_fails_before_prewrite_or_any_remote_mutation(self):
        args = sync_args()
        job = SYNC.SyncJob("one", (Path("/tmp/source"),), "/var/www/html/one")
        lock = object()
        with (
            mock.patch.object(SYNC, "parse_args", return_value=args),
            mock.patch.object(SYNC, "validate_args"),
            mock.patch.object(
                SYNC, "resolve_project", return_value=Path("/tmp/customer"),
            ),
            mock.patch.object(SYNC, "build_jobs", return_value=[job]),
            mock.patch.object(SYNC, "run_predeploy_test_gate"),
            mock.patch.object(SYNC, "verify_predeploy_test_approval"),
            mock.patch.object(
                SYNC, "load_frozen_password_contract", return_value=PASSWORD,
            ),
            mock.patch.object(SYNC, "acquire_remote_deployment_lock", return_value=lock),
            mock.patch.object(SYNC, "assert_remote_deployment_lock"),
            mock.patch.object(
                SYNC, "prepare_global_sync", side_effect=RuntimeError("global conflict"),
            ),
            mock.patch.object(SYNC, "prepare_remote_source_write") as prewrite,
            mock.patch.object(SYNC, "ensure_remote_directories") as directories,
            mock.patch.object(SYNC, "set_remote_sync_marker") as marker,
            mock.patch.object(SYNC, "run_job") as rsync,
            mock.patch.object(SYNC, "release_remote_deployment_lock") as release,
            redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()),
        ):
            self.assertEqual(1, SYNC.main([]))
        prewrite.assert_not_called()
        directories.assert_not_called()
        marker.assert_not_called()
        rsync.assert_not_called()
        release.assert_called_once_with(lock)

    def test_prewrite_failure_blocks_first_remote_write(self):
        args = sync_args()
        job = SYNC.SyncJob("one", (Path("/tmp/source"),), "/var/www/html/one")
        lock = object()
        plan = SimpleNamespace(
            changed=False,
        )
        with (
            mock.patch.object(SYNC, "parse_args", return_value=args),
            mock.patch.object(SYNC, "validate_args"),
            mock.patch.object(
                SYNC, "resolve_project", return_value=Path("/tmp/customer"),
            ),
            mock.patch.object(SYNC, "build_jobs", return_value=[job]),
            mock.patch.object(SYNC, "run_predeploy_test_gate"),
            mock.patch.object(SYNC, "verify_predeploy_test_approval"),
            mock.patch.object(
                SYNC, "load_frozen_password_contract", return_value=PASSWORD,
            ),
            mock.patch.object(SYNC, "acquire_remote_deployment_lock", return_value=lock),
            mock.patch.object(SYNC, "assert_remote_deployment_lock"),
            mock.patch.object(SYNC, "prepare_global_sync", return_value=plan),
            mock.patch.object(SYNC, "sync_jobs_have_changes", return_value=(job,)),
            mock.patch.object(
                SYNC, "remote_management_placeholder_needed", return_value=False,
            ),
            mock.patch.object(
                SYNC, "prepare_remote_source_write",
                side_effect=RuntimeError("docker stop failed"),
            ),
            mock.patch.object(SYNC, "ensure_remote_directories") as directories,
            mock.patch.object(SYNC, "set_remote_sync_marker") as marker,
            mock.patch.object(SYNC, "run_job") as rsync,
            mock.patch.object(SYNC, "release_remote_deployment_lock") as release,
            redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()),
        ):
            self.assertEqual(1, SYNC.main([]))
        directories.assert_not_called()
        marker.assert_not_called()
        rsync.assert_not_called()
        release.assert_called_once_with(lock)

    def test_lock_release_failure_does_not_hide_prewrite_failure(self):
        args = sync_args()
        job = SYNC.SyncJob("one", (Path("/tmp/source"),), "/var/www/html/one")
        lock = object()
        plan = SimpleNamespace(changed=False)
        error_output = io.StringIO()
        with (
            mock.patch.object(SYNC, "parse_args", return_value=args),
            mock.patch.object(SYNC, "validate_args"),
            mock.patch.object(
                SYNC, "resolve_project", return_value=Path("/tmp/customer"),
            ),
            mock.patch.object(SYNC, "build_jobs", return_value=[job]),
            mock.patch.object(SYNC, "run_predeploy_test_gate"),
            mock.patch.object(SYNC, "verify_predeploy_test_approval"),
            mock.patch.object(
                SYNC, "load_frozen_password_contract", return_value=PASSWORD,
            ),
            mock.patch.object(
                SYNC, "acquire_remote_deployment_lock", return_value=lock,
            ),
            mock.patch.object(SYNC, "assert_remote_deployment_lock"),
            mock.patch.object(SYNC, "prepare_global_sync", return_value=plan),
            mock.patch.object(
                SYNC, "sync_jobs_have_changes", return_value=(job,),
            ),
            mock.patch.object(
                SYNC, "remote_management_placeholder_needed", return_value=False,
            ),
            mock.patch.object(
                SYNC, "prepare_remote_source_write",
                side_effect=RuntimeError("docker prewrite root cause"),
            ),
            mock.patch.object(SYNC, "ensure_remote_directories") as directories,
            mock.patch.object(SYNC, "set_remote_sync_marker") as marker,
            mock.patch.object(SYNC, "run_job") as rsync,
            mock.patch.object(
                SYNC, "release_remote_deployment_lock",
                side_effect=RuntimeError("holder cleanup rc=255"),
            ),
            redirect_stdout(io.StringIO()), redirect_stderr(error_output),
        ):
            self.assertEqual(1, SYNC.main([]))
        self.assertIn("docker prewrite root cause", error_output.getvalue())
        self.assertIn("holder cleanup rc=255", error_output.getvalue())
        directories.assert_not_called()
        marker.assert_not_called()
        rsync.assert_not_called()

    def test_failed_sync_releases_lock_but_keeps_persistent_marker(self):
        events: list[str] = []
        args = sync_args()
        job = SYNC.SyncJob("one", (Path("/tmp/source"),), "/var/www/html/one")
        with (
            mock.patch.object(SYNC, "parse_args", return_value=args),
            mock.patch.object(SYNC, "validate_args"),
            mock.patch.object(SYNC, "resolve_project", return_value=Path("/tmp/customer")),
            mock.patch.object(SYNC, "build_jobs", return_value=[job]),
            mock.patch.object(SYNC, "run_predeploy_test_gate"),
            mock.patch.object(SYNC, "verify_predeploy_test_approval"),
            mock.patch.object(
                SYNC, "load_frozen_password_contract", return_value=PASSWORD,
            ),
            mock.patch.object(SYNC, "acquire_remote_deployment_lock", return_value=object()),
            mock.patch.object(
                SYNC, "prepare_global_sync",
                return_value=SimpleNamespace(
                    changed=False,
                ),
            ),
            mock.patch.object(SYNC, "sync_jobs_have_changes", return_value=(job,)),
            mock.patch.object(
                SYNC, "remote_management_placeholder_needed", return_value=False,
            ),
            mock.patch.object(SYNC, "prepare_remote_source_write", return_value=True),
            mock.patch.object(SYNC, "ensure_remote_directories"),
            mock.patch.object(SYNC, "assert_remote_deployment_lock"),
            mock.patch.object(
                SYNC, "set_remote_sync_marker",
                side_effect=lambda _args, *, present: events.append(
                    "marker:on" if present else "marker:off"
                ),
            ),
            mock.patch.object(SYNC, "run_job", side_effect=RuntimeError("broken rsync")),
            mock.patch.object(SYNC, "commit_remote_global") as commit,
            mock.patch.object(
                SYNC, "release_remote_deployment_lock",
                side_effect=lambda _lock: events.append("unlock"),
            ),
        ):
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                result = SYNC.main([])
        self.assertEqual(1, result)
        self.assertEqual(["marker:on", "unlock"], events)
        commit.assert_not_called()


class _PrototypeReleaseIntent(NamedTuple):
    release_id: str
    project: str
    tagged_commit: str
    tested_commit: str
    tested_tree: str


class _PrototypePublisherProof(NamedTuple):
    """In-memory synthetic input supplied independently, never a public record format."""

    intent: _PrototypeReleaseIntent
    archive_sha256: str
    source_manifest_sha256: str


def _select_private_release_proof_prototype(
    guard, *, intended, publisher_proofs, observed_archive_sha256, observed_manifest_sha256,
):
    """Pre-Q155 prototype over fixtures supplied independently; not an issuer verifier."""
    def valid_intent(value):
        return (
            type(value) is _PrototypeReleaseIntent
            and all(type(key) is str and key.strip() for key in value[:2])
            and all(type(oid) is str and re.fullmatch("[0-9a-f]{40}", oid) for oid in value[2:])
        )

    def valid_digest(value):
        return type(value) is str and re.fullmatch("[0-9a-f]{64}", value) is not None

    if not valid_intent(intended) or type(publisher_proofs) is not tuple:
        return None
    if any(
        type(proof) is not _PrototypePublisherProof or not valid_intent(proof.intent)
        for proof in publisher_proofs
    ):
        return None
    # Intended release/project selects; received digests never break a tie.
    matches = [proof for proof in publisher_proofs if proof.intent[:2] == intended[:2]]
    if len(matches) != 1:
        return None
    (proof,) = matches
    if (
        proof.intent != intended
        or not all(valid_digest(value) for value in (
            proof.archive_sha256, proof.source_manifest_sha256,
            observed_archive_sha256, observed_manifest_sha256,
        ))
        or proof.archive_sha256 != observed_archive_sha256
        or proof.source_manifest_sha256 != observed_manifest_sha256
    ):
        return None
    # Tested commit/tree are separate proof checks, not release identity.
    return guard._NativeArchiveReleaseAuthority(
        archive_sha256=proof.archive_sha256,
        source_commit=proof.intent.tagged_commit,
        source_manifest_sha256=proof.source_manifest_sha256,
        release_id=proof.intent.release_id,
        project=proof.intent.project,
    )


class PrivateReleaseProofSelectionPrototypeTests(unittest.TestCase):
    def setUp(self):
        self.guard = guard_module()
        self.intended = _PrototypeReleaseIntent(
            "fixture-release-10", "fixture-project", "12" * 20, "34" * 20, "56" * 20,
        )
        independently_issued = _PrototypeReleaseIntent(
            "fixture-release-10", "fixture-project", "12" * 20, "34" * 20, "56" * 20,
        )
        self.assertIsNot(self.intended, independently_issued)
        self.proof = _PrototypePublisherProof(independently_issued, "ab" * 32, "cd" * 32)

    def select(self, publisher_proofs, *, archive_sha="ab" * 32, manifest_sha="cd" * 32):
        return _select_private_release_proof_prototype(
            self.guard, intended=self.intended, publisher_proofs=publisher_proofs,
            observed_archive_sha256=archive_sha, observed_manifest_sha256=manifest_sha,
        )

    def test_publisher_proof_yields_native_authority_for_distinct_tagged_and_tested_objects(self):
        unrelated = self.proof._replace(intent=self.intended._replace(project="other-project"))
        self.assertNotEqual(self.intended.tagged_commit, self.intended.tested_commit)
        expected = self.guard._NativeArchiveReleaseAuthority(
            archive_sha256="ab" * 32, source_commit="12" * 20,
            source_manifest_sha256="cd" * 32,
            release_id="fixture-release-10", project="fixture-project",
        )
        actual = self.select((unrelated, self.proof))
        self.assertIs(type(actual), type(expected))
        self.assertEqual(actual, expected)

    def test_missing_duplicate_stale_and_cross_project_proof_do_not_fall_back_to_package(self):
        old_release = self.proof._replace(intent=self.intended._replace(release_id="fixture-release-9"))
        other_project = self.proof._replace(intent=self.intended._replace(project="other-project"))
        same_key_different_archive = self.proof._replace(archive_sha256="ef" * 32)
        same_source_untrusted_receipt = SimpleNamespace(
            intent=self.intended, archive_sha256="ab" * 32, source_manifest_sha256="cd" * 32,
        )
        for supplied in (
            (), (self.proof, self.proof), (self.proof, same_key_different_archive),
            (old_release,), (other_project,), (same_source_untrusted_receipt,),
        ):
            with self.subTest(supplied=supplied):
                self.assertIsNone(self.select(supplied))

    def test_publisher_proof_refuses_tag_tested_commit_tree_archive_or_manifest_drift(self):
        for field in ("tagged_commit", "tested_commit", "tested_tree"):
            with self.subTest(object_id=field):
                changed = self.intended._replace(**{field: "78" * 20})
                self.assertIsNone(self.select((self.proof._replace(intent=changed),)))
        self.assertIsNone(self.select((self.proof,), archive_sha="ef" * 32))
        self.assertIsNone(self.select((self.proof,), manifest_sha="ef" * 32))


class _PrivatePublisherDirectoryBinding(NamedTuple):
    """Borrowed synthetic directory FD pinned outside the upload path."""

    directory_fd: int
    device: int
    inode: int
    publisher_uid: int


_PRIVATE_PUBLISHER_FIXTURE_LEAF = "synthetic-release-proof.record"
_PRIVATE_PUBLISHER_FIXTURE_LIMIT = 4096


def _private_publisher_proof_from_directory(
    guard, *, directory, decode_fixture, intended, observed_archive_sha256, observed_manifest_sha256,
):
    """Unwired fixture only: no real role, file format, publisher or runtime locator."""
    if (type(directory) is not _PrivatePublisherDirectoryBinding
            or not all(type(value) is int and value >= 0 for value in directory)
            or directory.directory_fd <= 2):
        return None
    root = directory.directory_fd
    leaf = _PRIVATE_PUBLISHER_FIXTURE_LEAF
    cap = _PRIVATE_PUBLISHER_FIXTURE_LIMIT

    def stamp(info):
        return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
                info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)

    def named_record():
        return os.stat(leaf, dir_fd=root, follow_symlinks=False)

    try:
        original_dir = os.fstat(root)
        if (not stat.S_ISDIR(original_dir.st_mode)
                or (original_dir.st_dev, original_dir.st_ino) != (directory.device, directory.inode)
                or original_dir.st_uid != directory.publisher_uid
                or original_dir.st_mode & 0o022
                or fcntl.fcntl(root, fcntl.F_GETFL) & os.O_ACCMODE != os.O_RDONLY):
            return None
        original_record = named_record()
        if (not stat.S_ISREG(original_record.st_mode)
                or original_record.st_dev != original_dir.st_dev
                or original_record.st_uid != directory.publisher_uid
                or original_record.st_mode & 0o022 or original_record.st_nlink != 1
                or not 0 < original_record.st_size <= cap):
            return None
        directory_stamp = stamp(original_dir)
        record_stamp = stamp(original_record)
        fd = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=root)
        try:
            def still_bound():
                return (stamp(os.fstat(fd)) == record_stamp
                        and stamp(named_record()) == record_stamp
                        and stamp(os.fstat(root)) == directory_stamp)

            if not still_bound():
                return None
            body = bytearray()
            while len(body) <= cap:
                part = os.read(fd, cap + 1 - len(body))
                if not part:
                    break
                body.extend(part)
            if len(body) != original_record.st_size or not still_bound():
                return None
            proof = decode_fixture(bytes(body))
            if not still_bound():
                return None
            return _select_private_release_proof_prototype(
                guard, intended=intended, publisher_proofs=(proof,),
                observed_archive_sha256=observed_archive_sha256,
                observed_manifest_sha256=observed_manifest_sha256,
            )
        finally:
            os.close(fd)
    except (OSError, TypeError, ValueError, OverflowError):
        return None


class PrivatePublisherDirectoryCapabilityTests(unittest.TestCase):
    """One owned synthetic tree; POSIX mode tests do not prove OS role isolation."""

    RECORD = b"opaque test-only publisher proof bytes\n"
    STALE = b"another test-only publisher proof\n"
    CAP = 4096

    def setUp(self):
        self.guard = guard_module()
        owned = Path(os.environ["HTTP_TEST_OWNED_ROOT"]).resolve(strict=True)
        temporary = tempfile.TemporaryDirectory(dir=owned, prefix="h7-publisher-fixture-")
        self.addCleanup(temporary.cleanup)
        fixture_root = Path(temporary.name).resolve(strict=True)
        self.assertEqual(owned, fixture_root.parent)
        self.publisher = fixture_root / "publisher"
        self.publisher.mkdir(mode=0o700)
        self.upload = fixture_root / "upload"
        self.upload.mkdir(mode=0o700)
        self.record = self.publisher / "synthetic-release-proof.record"
        descriptor = os.open(self.publisher, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        self.addCleanup(os.close, descriptor)
        held = os.fstat(descriptor)
        self.directory = _PrivatePublisherDirectoryBinding(
            descriptor, held.st_dev, held.st_ino, os.getuid(),
        )
        self.intended = _PrototypeReleaseIntent(
            "offline-release-10", "offline-project", "01" * 20, "02" * 20, "03" * 20,
        )
        self.issued = _PrototypePublisherProof(_PrototypeReleaseIntent(
            "offline-release-10", "offline-project", "01" * 20, "02" * 20, "03" * 20,
        ), "12" * 32, "34" * 32)
        self.assertIsNot(self.intended, self.issued.intent)
        self.decode = mock.Mock(side_effect=self.decode_opaque_fixture)

    def decode_opaque_fixture(self, raw):
        if raw == self.RECORD:
            return self.issued
        if raw == self.STALE:
            return self.issued._replace(intent=self.issued.intent._replace(release_id="offline-release-9"))
        raise ValueError("unrecognized synthetic record")

    def put(self, body, path=None):
        record = self.record if path is None else path
        with record.open("xb") as stream:
            stream.write(body)
        record.chmod(0o600)

    def select(self, *, directory=None, intended=None, archive="12" * 32, manifest="34" * 32):
        return _private_publisher_proof_from_directory(
            self.guard, directory=self.directory if directory is None else directory,
            decode_fixture=self.decode, intended=self.intended if intended is None else intended,
            observed_archive_sha256=archive, observed_manifest_sha256=manifest,
        )

    def test_configured_directory_returns_only_exact_independent_authority(self):
        self.put(self.RECORD)
        self.put(self.STALE, self.upload / self.record.name)
        expected = self.guard._NativeArchiveReleaseAuthority(
            archive_sha256="12" * 32, source_commit="01" * 20,
            source_manifest_sha256="34" * 32, release_id="offline-release-10",
            project="offline-project",
        )
        self.assertNotEqual(self.intended.tagged_commit, self.intended.tested_commit)
        self.assertEqual(expected, self.select(), "held publisher record should produce exact authority")
        self.decode.assert_called_once_with(self.RECORD)
        self.assertEqual(self.directory.inode, os.fstat(self.directory.directory_fd).st_ino)

    def test_no_missing_stale_malformed_or_upload_derived_fallback(self):
        self.put(self.RECORD, self.upload / self.record.name)
        self.assertIsNone(self.select())
        self.decode.assert_not_called()
        for raw in (self.STALE, b"not a fixture record"):
            self.put(raw)
            self.assertIsNone(self.select())
            self.record.unlink()
        self.put(self.RECORD)
        self.assertIsNone(self.select(archive="56" * 32))
        self.assertIsNone(self.select(manifest="78" * 32))
        for key, other in (("project", "other-offline-project"), ("tagged_commit", "04" * 20),
                           ("tested_commit", "05" * 20), ("tested_tree", "06" * 20)):
            with self.subTest(key=key):
                self.assertIsNone(self.select(intended=self.intended._replace(**{key: other})))

    def test_untrusted_writer_mode_wrong_directory_identity_and_symlink_refuse_before_decode(self):
        alternate = self.upload / "alternate"
        self.put(self.RECORD, alternate)
        self.record.symlink_to(alternate)
        self.assertIsNone(self.select())
        self.record.unlink()
        self.put(self.RECORD)
        self.assertIsNone(self.select(directory=self.directory._replace(inode=self.directory.inode + 1)))
        self.assertIsNone(self.select(directory=self.directory._replace(publisher_uid=os.getuid() + 1)))
        self.record.chmod(0o620)
        self.assertIsNone(self.select())
        self.record.chmod(0o600)
        self.publisher.chmod(0o720)
        self.assertIsNone(self.select())
        self.publisher.chmod(0o700)
        self.decode.assert_not_called()

    def test_nonregular_multilink_oversize_and_early_eof_refuse_before_decode(self):
        self.record.mkdir()
        self.assertIsNone(self.select())
        self.record.rmdir()
        self.put(b"x" * (self.CAP + 1))
        self.assertIsNone(self.select())
        self.record.unlink()
        self.put(self.RECORD)
        other_name = self.publisher / "second-name"
        os.link(self.record, other_name)
        self.assertIsNone(self.select())
        other_name.unlink()
        with mock.patch.object(os, "read", return_value=b""):
            self.assertIsNone(self.select())
        self.decode.assert_not_called()

    def test_rebind_even_with_identical_bytes_does_not_mint_authority(self):
        self.put(self.RECORD)
        replacement = self.publisher / "replacement"
        self.put(self.RECORD, replacement)
        initial = self.record.stat().st_ino

        def sibling_publisher_replaces(raw):
            os.replace(replacement, self.record)
            return self.decode_opaque_fixture(raw)

        self.decode.side_effect = sibling_publisher_replaces
        self.assertIsNone(self.select())
        self.assertNotEqual(initial, self.record.stat().st_ino,
                            "the fixture must reach the real named-rebind control")
        self.decode.assert_called_once_with(self.RECORD)


def _diagnose_private_expected_publisher_archive(
    guard, *, directory, decode_fixture, intended, lock_path, http_root, state_root,
    descriptor, archive_sha256, manifest_sha256,
):
    """Private receiver ordering seam; cannot perform any deployment."""
    release = _private_publisher_proof_from_directory(
        guard, directory=directory, decode_fixture=decode_fixture, intended=intended,
        observed_archive_sha256=archive_sha256, observed_manifest_sha256=manifest_sha256,
    )
    if type(release) is not guard._NativeArchiveReleaseAuthority:
        raise guard.GuardError("independent publisher record is absent or disagrees with modern intent")
    return guard.run_locked_archive(
        lock_path, http_root, None, archive_sha256, manifest_sha256,
        runtime="native", state_root=state_root, _archive_fd=descriptor, _native_release=release,
    )


def _private_ledger_commit_pair_matches(intent, capture_git):
    """Pre-Q155 toy check for the A.10/A.11 relation, not release or full-run authority."""
    if type(intent) is not _PrototypeReleaseIntent or not all(
        type(oid) is str and re.fullmatch("[0-9a-f]{40}", oid)
        for oid in (intent.tested_commit, intent.tested_tree, intent.tagged_commit)
    ):
        return False
    try:
        tested = capture_git("show", "-s", "--format=%H%x00%T", intent.tested_commit)
        if tested != (intent.tested_commit + "\0" + intent.tested_tree + "\n").encode("ascii"):
            return False
        release = capture_git("show", "-s", "--format=%H%x00%P", intent.tagged_commit)
        if release != (intent.tagged_commit + "\0" + intent.tested_commit + "\n").encode("ascii"):
            return False
        # Use the same diff-tree path boundary as preflight_full.py::is_ledger;
        # check the pair's exact parent and raw modes/blob identities as well.
        delta = capture_git(
            "diff-tree", "--no-commit-id", "--no-renames", "--raw", "--no-abbrev", "-r", "-z",
            intent.tested_commit, intent.tagged_commit, "--",
        ).split(b"\0")
    except (OSError, subprocess.SubprocessError):
        return False
    if len(delta) != 3 or delta[1:] != [b"test_cases/script_test_approved_hashes.json", b""]:
        return False
    metadata = re.fullmatch(rb":100644 100644 ([0-9a-f]{40}) ([0-9a-f]{40}) M", delta[0])
    return metadata is not None and metadata[1] != metadata[2]


class PrivateReleaseLedgerRelationPrototypeTests(unittest.TestCase):
    LEDGER = "test_cases/script_test_approved_hashes.json"
    SOURCE = "tools/h7_synthetic_source.py"

    def setUp(self):
        owned = Path(os.environ["HTTP_TEST_OWNED_ROOT"]).resolve(strict=True)
        self.repo = Path(self.enter_fixture(owned)).resolve(strict=True)
        self.assertEqual(self.repo.parent, owned)
        self.git("init", "--quiet", "--template=")
        for relative, content in (
            (self.LEDGER, b'{"fixture": "previous"}\n'),
            (self.SOURCE, b"# not executed; synthetic tested source\n"),
        ):
            path = self.repo / relative
            path.parent.mkdir()
            path.write_bytes(content)
            path.chmod(0o644)
        self.tested_commit = self.commit("synthetic tested source")
        # Capture the tested source object's tree independently, before the
        # synthetic ledger commit is created.
        self.tested_tree = self.git("rev-parse", self.tested_commit + "^{tree}").strip().decode("ascii")
        (self.repo / self.LEDGER).write_bytes(b'{"fixture": "runner result"}\n')
        self.ledger_commit = self.commit("synthetic runner ledger", self.tested_commit)

    def enter_fixture(self, owned):
        temporary = tempfile.TemporaryDirectory(dir=owned, prefix="h7-release-pair-")
        self.addCleanup(temporary.cleanup)
        return temporary.name

    def git(self, *arguments):
        # All Git reads/writes are limited to this synthetic repository, with
        # no working checkout, actual ref, host credentials or remote.
        fixed_author = {
            "NAME": "H7 synthetic fixture", "EMAIL": "h7-fixture@example.invalid",
            "DATE": "2000-01-01T00:00:00+00:00",
        }
        environment = {
            "PATH": "/usr/bin:/bin", "LANG": "C", "HOME": str(self.repo),
            "TMPDIR": str(self.repo), "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_NO_LAZY_FETCH": "1", "GIT_NO_REPLACE_OBJECTS": "1", "GIT_ALLOW_PROTOCOL": "",
        }
        environment.update(
            {f"GIT_{role}_{key}": value for role in ("AUTHOR", "COMMITTER")
             for key, value in fixed_author.items()},
        )
        return subprocess.run(
            ["/usr/bin/git", "--no-replace-objects", "--literal-pathspecs",
             "-c", "core.hooksPath=/dev/null", "-C", str(self.repo), *arguments],
            cwd=self.repo, env=environment, stdin=subprocess.DEVNULL,
            capture_output=True, check=True, timeout=10,
        ).stdout

    def commit(self, label, *parents, chmod=None):
        self.git("add", "--", self.LEDGER, self.SOURCE)
        if chmod is not None:
            self.git("add", "--chmod=" + chmod, "--", self.LEDGER)
        tree = self.git("write-tree").strip().decode("ascii")
        return self.git(
            "commit-tree", tree, *(part for parent in parents for part in ("-p", parent)),
            "-m", label,
        ).strip().decode("ascii")

    def intent(self, tagged_commit):
        return _PrototypeReleaseIntent(
            "synthetic-release", "synthetic-project", tagged_commit,
            self.tested_commit, self.tested_tree,
        )

    def _reviewed_a11_public_send(self, base, project, version, tested, tested_tree, tagged, *, selected, cli=False, replace_output=False, install=False):
        core = UPLOAD.package_core
        # The synthetic publisher retains the digest and tag object separately
        # before delivery. The fetched text cannot provide its own approval.
        report = "\n".join((
            f"[INFO] prepush_check {version} --stage push; doc /public",
            *(f"[OK] P1 {r} /public/{n}: tag {version} is annotated and names the ledger commit "
              f"{tagged}, the claude/http-v3.1 tip and the main tree HEAD"
              for r, n in (("work clone", "work"), ("main tree", "main"))),
            "--- sub-tool outputs ---", "RESULT: PASS", "", "RESULT: PASS", "",
        )).encode()
        pin = hashlib.sha256(report).hexdigest()
        annotated = self.git("rev-parse", "refs/tags/" + version).decode().strip()
        expected_manifest = core.write_deployment_source_manifest(base / "public-witness-manifest").read_bytes()
        selected_ids = []
        observed = []

        def evidence(frozen, digest, has_claim):
            self.assertEqual(hashlib.sha256(frozen.read_bytes()).hexdigest(), digest)
            with tarfile.open(frozen, "r:gz") as bundle:
                def named(name):
                    return [x for x in bundle.getmembers() if x.name.removeprefix("./") == name]
                manifests = named("infra/docker/deployment-source-manifest.json")
                self.assertEqual(len(manifests), 1)
                self.assertEqual(bundle.extractfile(manifests[0]).read(), expected_manifest)
                provenance = named("deployment-source-provenance.json")
                self.assertEqual(len(provenance), int(has_claim))
                if has_claim:
                    self.assertTrue(provenance[0].isfile())
                    self.assertEqual(json.loads(bundle.extractfile(provenance[0]).read()), {
                        "schema_version": 1, "source_commit": tagged, "release_id": version,
                        "project": project.name, "source_manifest_sha256": hashlib.sha256(expected_manifest).hexdigest(),
                    })
                    self.assertNotEqual(tagged, tested)
            observed.append((route, state, digest))

        if replace_output:
            # Two legitimate local publications share a user-selected output name.
            # Schedule the competing --force strictly after the first builder returns.
            dest = base / "same-name-upload.tar.gz"
            receipt = base / "public-push-receipt.txt"
            receipt.write_bytes(report)
            argv = [str(project), "fixture.invalid", "--runtime", "native", "--exclude-apps", "--output", str(dest)]
            real_freeze = UPLOAD.frozen_archive_for_upload
            route, state = "direct", "selected"
            def replace_then_freeze(named):
                self.assertEqual(named, dest)
                evidence(dest, hashlib.sha256(dest.read_bytes()).hexdigest(), True)
                contender = UPLOAD.parse_args([*argv, "--force"])
                UPLOAD.resolve_apps_policy(contender)
                self.assertEqual(core.create_package(contender, day0_all=False, artifact_kind="upload"), dest)
                evidence(dest, hashlib.sha256(dest.read_bytes()).hexdigest(), False)
                self.assertNotEqual(observed[0][2], observed[1][2])
                return real_freeze(named)
            with (mock.patch.object(UPLOAD, "frozen_archive_for_upload", side_effect=replace_then_freeze),
                  mock.patch.object(UPLOAD, "upload") as transport,
                  redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as error):
                rc = UPLOAD.main([*argv, "--native-a11", version, annotated, tested, tested_tree, str(receipt), pin])
            self.assertEqual(len(observed), 2)
            transport.assert_not_called()
            self.assertEqual(rc, 1)
            self.assertIn("approved native archive changed before upload", error.getvalue())
            return
        states = ("selected",) if install else ("selected", "bad-receipt", "absent") if cli else (("selected",) if selected else ("bad-receipt", "absent"))
        for state in states:
            def choose():
                selected_ids.append(state)
                return core._select_a11_native_release(
                    project=project.name, release_id=version, tag_object=annotated,
                    tested_commit=tested, tested_tree=tested_tree, push_receipt_sha256=pin,
                    read_push_receipt=lambda: report if state == "selected" else report + b"changed\n",
                    verify_normal_full=UPLOAD.verify_predeploy_test_approval)
            for route in ("direct", "relay"):
                with self.subTest(route=route, selection=state):
                    selected_ids.clear()
                    observed.clear()
                    dest = base / (f"{state}-{route}" + (".tar.gz" if route == "direct" else ""))
                    def no_network(args, frozen, *, expected_sha256):
                        self.assertEqual(route, "direct")
                        evidence(frozen, expected_sha256, state == "selected")
                    publish = UPLOAD.publish_relay_bundle
                    def local_bundle(destination, frozen, *, project_name, runtime, expected_archive_sha256):
                        self.assertEqual(route, "relay")
                        evidence(frozen, expected_archive_sha256, state == "selected")
                        return publish(destination, frozen, project_name=project_name, runtime=runtime,
                                       expected_archive_sha256=expected_archive_sha256)
                    args = ([str(project), "fixture.invalid", "--runtime", "native", "--exclude-apps", "--output", str(dest)]
                            if route == "direct" else
                            [str(project), "--runtime", "native", "--relay-bundle", str(dest)])
                    kw = {"approved_native_release": choose} if state != "absent" else {}
                    if install and route == "direct":
                        remote_root = str(base/"installed-direct"/"existing-live-root")
                        self.assertRegex(remote_root, UPLOAD.SAFE_REMOTE_DIR)
                        args += ["--remote-root", remote_root]
                    receipt = base / "public-push-receipt.txt"
                    if cli and state != "absent":
                        receipt.write_bytes(report if state == "selected" else report + b"changed\n")
                        args += ["--native-a11", version, annotated, tested, tested_tree, str(receipt), pin]
                    with mock.patch.object(UPLOAD, "upload", side_effect=no_network), \
                            mock.patch.object(UPLOAD, "publish_relay_bundle", side_effect=local_bundle), \
                            mock.patch.object(sys, "argv", ["tar-for-upload.py", *args]), \
                            mock.patch.object(core, "_read_frozen_regular_bytes", wraps=core._read_frozen_regular_bytes) as reads, \
                            redirect_stdout(io.StringIO()) as public_out, redirect_stderr(io.StringIO()):
                        result = UPLOAD.main() if cli else UPLOAD.main(args, **kw)
                    if cli:
                        self.assertEqual(sum(c.args[0] == receipt for c in reads.call_args_list),
                                         {"absent": 0, "bad-receipt": 1, "selected": 2}[state])
                    if state == "bad-receipt":
                        self.assertNotEqual(result, 0)
                        self.assertEqual(selected_ids, [] if cli else [state])
                        self.assertEqual(observed, [])
                        self.assertFalse(dest.exists())
                    else:
                        self.assertEqual(result, 0)
                        self.assertEqual(selected_ids, [state, state] if state == "selected" and not cli else [])
                        self.assertEqual([(r, s) for r, s, _ in observed], [(route, state)])
                        artifact = dest if route == "direct" else dest / (project.name + "-upload.tar.gz")
                        self.assertEqual(hashlib.sha256(artifact.read_bytes()).hexdigest(), observed[0][2])
                        if install:
                            lines = [shlex.split(line.strip()) for line in public_out.getvalue().splitlines()
                                     if line.strip().startswith("sudo python3 ") and "--native-release " in line]
                            commands = [line for line in lines if "--verify-only" not in line]
                            self.assertEqual(len(commands), 1, "publisher must supply one copyable selected-native install command")
                            self.assertEqual(len(lines), 2)
                            verify,command = lines
                            self.assertEqual(verify[:2],["sudo","python3"])
                            self.assertIn("--verify-only",verify)
                            self.assertEqual([word for word in verify if word!="--verify-only"],command)
                            if route=="direct":
                                self.assertIn("--root",command,"selected direct install must retain its non-default remote root")
                                self.assertEqual(command[command.index("--root")+1],args[args.index("--remote-root")+1])
                            fields = command[command.index("--native-release")+1:]
                            self.assertEqual(fields, [observed[0][2], tagged, hashlib.sha256(expected_manifest).hexdigest(), version, project.name])
                            self._ordinary_archive_cli_on_existing_tree(base/("installed-"+route), artifact, verify, command)

    def _ordinary_archive_cli_on_existing_tree(self, base, archive, verify, command):
        # Only adapt host identity, global service paths and process boundary to public fixture custody.
        # The source parser, verifier, held FD, ordinary update/lock/overlay/commit and both readers are real.
        from test_cases.test_deploy_upload_archive import load_installer
        installer = load_installer()
        guard = load_module("h7_ordinary_public_guard", TOOLS/"deployment_prewrite_guard.py")
        uid, gid = os.getuid(), os.getgid()
        self.assertNotEqual(uid, 0)
        base.mkdir(mode=0o700)
        root, state = base/"existing-live-root", base/"state"
        root.mkdir(mode=0o700); state.mkdir(mode=0o700)
        keep = root/"local-preserved.txt"; keep.write_text("keep\n")
        archive.chmod(0o600)
        apply = installer.deploy_archive; app_events = []
        locked = guard.run_locked_archive
        def ordinary(*args, **kwargs):
            self.assertNotIn("owned_native_state", kwargs)
            self.assertEqual(args,(Path(command[3]),))
            # Bind the printed archive to this copy; a relay's unchanged default live root
            # is mapped only at this fixture boundary. Never call sudo or a real system path.
            if "--root" in command:
                self.assertEqual(kwargs["root"],root)
            else:
                self.assertEqual(kwargs["root"],Path("/var/www/html"))
                kwargs["root"] = root
            return apply(archive, **kwargs, required_uid=uid, staging_parent=base)
        def held(*args, **kwargs):
            self.assertEqual(args[1],root)
            app_events.append("ordinary-archive")
            return locked(*args, **kwargs, state_root=state, _ownership_target=(uid,gid))
        def embedded(command, *, archive_fd, guard_source, env):
            self.assertEqual(guard_source, (TOOLS/"deployment_prewrite_guard.py").read_text())
            self.assertEqual(command[command.index("--archive-fd")+1],str(archive_fd))
            self.assertNotIn("--owned-native-install",command)
            out,err=io.StringIO(),io.StringIO()
            quiesce=guard.quiesce_for_source_update
            with (mock.patch.object(guard,"run_locked_archive",side_effect=held),
                  mock.patch.object(guard,"quiesce_for_source_update",side_effect=lambda *a,**kw:quiesce(*a,**kw,which=lambda tool:None)),
                  mock.patch.object(guard,"stop_native_ztp_monitors",return_value=()),
                  redirect_stdout(out),redirect_stderr(err)):
                rc=guard.main(command[2:])
            return subprocess.CompletedProcess(command,rc,out.getvalue().encode(),err.getvalue().encode())
        cli_os = SimpleNamespace(**{**vars(os), "geteuid": lambda: 0})
        with (mock.patch.object(installer,"os",cli_os),
              mock.patch.object(installer,"deploy_archive",side_effect=ordinary),
              mock.patch.object(installer,"run_guard",side_effect=embedded)):
            # Only the front CLI sees the administrator identity; actual UID, FD owners and guard stay non-root.
            def invoke(opts):
                with redirect_stdout(io.StringIO()),redirect_stderr(io.StringIO()):
                    return installer.main(opts)
            argv = command[3:]
            start = argv.index("--native-release")
            fields = argv[start+1:]
            for invalid in (argv[:start], ["docker" if value=="native" else value for value in argv],
                            [*argv[:start+1], "0"*64, *fields[1:]]):
                self.assertNotEqual(invoke(invalid),0)
            self.assertEqual(invoke(verify[3:]),0)
            self.assertEqual(app_events,[])
            self.assertEqual(tuple(root.iterdir()),(keep,))
            self.assertEqual(invoke(argv),0)
        self.assertEqual(app_events,["ordinary-archive"])
        self.assertEqual(keep.read_text(),"keep\n")
        self.assertFalse((root/".sync-code-in-progress").exists())
        for rel in ("infiniband/bringup/xdr-upgrade/upgrade.py","infiniband/bringup/xdr-initial-setup/initial-setup.py"):
            shown = subprocess.check_output([sys.executable,"-I","-S","-B",str(root/rel),"--version"],
                    cwd=base,env={"HOME":str(base),"PATH":"/usr/bin:/bin"},stdin=subprocess.DEVNULL,text=True,timeout=20)
            self.assertTrue(shown.strip().endswith("(source commit "+fields[1]+")"), shown)

    def test_a11_publisher_selector_binds_reviewed_push_record_normal_gate_and_manifest(self):
        core = UPLOAD.package_core
        version = "v3.1.4"  # only a disposable, historical synthetic release
        # The shared fixture builds raw commit-tree objects without checking
        # any out. Point this disposable repository's HEAD at the ledger too.
        self.git("update-ref", "HEAD", self.ledger_commit)
        self.git("tag", "-a", version, self.ledger_commit, "-m", "public old release")
        oid = self.git("rev-parse", "refs/tags/" + version).decode().strip()
        header = f"[INFO] prepush_check {version} --stage push; doc /public/docs"
        def row(label, sha):
            return (f"[OK] P1 {label} /public/project: tag {version} is annotated and names "
                    f"the ledger commit {sha}, the claude/http-v3.1 tip and the main tree HEAD")
        proof = "\n".join((header, row("work clone", self.ledger_commit), row("main tree", self.ledger_commit),
                           "--- sub-tool outputs ---", "RESULT: PASS", "", "RESULT: PASS", "")).encode()
        digest = lambda data: hashlib.sha256(data).hexdigest()
        manifest = b'{"files":[],"schema_version":1}\n'
        events = []
        def normal_gate(*, validation_only):
            self.assertIs(validation_only, False)
            events.append("normal-check")
        def generate(path):
            events.append("generate")
            path.write_bytes(manifest)
            return path
        def choose(payload, pin, tag=oid, gate=normal_gate):
            return core._select_a11_native_release(
                release_id=version, project="sample", tag_object=tag, tested_commit=self.tested_commit,
                tested_tree=self.tested_tree, push_receipt_sha256=pin, read_push_receipt=lambda:payload,
                verify_normal_full=gate)
        with mock.patch.object(core, "ROOT", self.repo), \
                mock.patch.object(core, "write_deployment_source_manifest", side_effect=generate):
            selected = choose(proof, digest(proof))
            self.assertEqual(["normal-check", "generate"], events)
            self.assertEqual((version, oid, self.ledger_commit, self.tested_commit, self.tested_tree,
                              "sample", digest(manifest)), tuple(selected))
            edited = proof.replace(self.ledger_commit.encode(), b"1" * 40, 1)
            # Even within the same git checkout a local report cannot nominate a new digest.
            for bad, pin in ((edited, digest(proof)), (edited, digest(edited)),
                             ((x := proof.replace(b"--stage push", b"--stage tag")), digest(x)),
                             ((x := proof.removesuffix(b"RESULT: PASS\n") + b"RESULT: FAIL 1\n"), digest(x)),
                             ((x := proof.replace(row("main tree", self.ledger_commit).encode(),
                                                  b"", 1)), digest(x)),
                             ((x := proof.replace(b"--- sub-tool outputs ---", row(
                                 "work clone", self.ledger_commit).encode() + b"\n--- sub-tool outputs ---")),
                              digest(x))):
                with self.subTest(pin=pin), self.assertRaises(ValueError):
                    choose(bad, pin)
            with self.assertRaises(ValueError):
                choose(proof, digest(proof), tag="3" * 40)
            events.clear()
            def failed_gate(*, validation_only):
                self.assertIs(validation_only, False)
                raise RuntimeError("no current normal proof")
            with self.assertRaisesRegex(RuntimeError, "no current normal proof"):
                choose(proof, digest(proof), gate=failed_gate)
            self.assertEqual([], events, "no manifest generation after proof refusal")

    def test_direct_ledger_child_binds_distinct_git_objects_with_unchanged_source(self):
        reference = self.intent(self.ledger_commit)
        self.assertNotEqual(reference.tagged_commit, reference.tested_commit)
        self.assertNotEqual(reference.tested_tree,
                            self.git("rev-parse", reference.tagged_commit + "^{tree}").strip().decode("ascii"))
        self.assertEqual(
            self.git("show", reference.tested_commit + ":" + self.SOURCE),
            self.git("show", reference.tagged_commit + ":" + self.SOURCE),
        )
        self.assertTrue(_private_ledger_commit_pair_matches(reference, self.git))

    def test_native_upload_requires_explicit_approved_release_context(self):
        self._exercise_approved_native_package(receive=False)

    def test_approved_native_package_same_fd_install_yields_tag_target(self):
        self._exercise_approved_native_package(receive=True)

    def test_native_a11_direct_refuses_valid_force_replacement_before_transport(self):
        self._exercise_approved_native_package(receive=True, reviewed_a11="cli-replaced-output")

    def test_publisher_command_binds_regular_installer_cli_and_both_installed_versions(self):
        self._exercise_approved_native_package(receive=True, ordinary_versions=True, reviewed_a11="cli-install")

    def test_completed_native_archive_reports_tag_target_from_both_installed_version_commands(self):
        self._exercise_approved_native_package(receive=True, ordinary_versions=True)

    def test_public_direct_sender_passes_selected_native_release_to_real_packager(self):
        self._exercise_approved_native_package(receive=False, public_route="direct")

    def test_public_relay_sender_passes_same_native_release_to_real_packager(self):
        self._exercise_approved_native_package(receive=False, public_route="relay")

    def test_reviewed_a11_selected_native_main_writes_provenance_in_both_frozen_archives(self):
        self._exercise_approved_native_package(receive=True, reviewed_a11="selected")

    def test_changed_or_absent_a11_selection_cannot_claim_either_public_send(self):
        self._exercise_approved_native_package(receive=True, reviewed_a11="refuse-or-unselected")

    def test_selected_native_sync_requires_guarded_commit_before_first_remote_operation(self):
        self._exercise_approved_native_package(receive=True, reviewed_a11="sync-holder")

    def test_selected_sync_uses_original_held_pipe_and_only_publishes_after_live_manifest_validation(self):
        self._exercise_approved_native_package(receive=True, reviewed_a11="sync-held-pipe")

    def test_publisher_cli_selects_direct_and_relay_and_refuses_altered_proof(self):
        self._exercise_approved_native_package(receive=True, reviewed_a11="cli-senders")

    def test_publisher_cli_selects_sync_and_rechecks_receipt_before_commit(self):
        self._exercise_approved_native_package(receive=True, reviewed_a11="cli-sync")

    def test_publisher_cli_never_downgrades_incomplete_or_incompatible_explicit_release(self):
        core = UPLOAD.package_core
        facts = ["--native-a11", "v3.1.4", "1"*40, "2"*40, "3"*40,
                 "/public-fixture/must-not-be-opened.txt", "4"*64]
        for tool in (UPLOAD, SYNC):
            base = ["public-project", "fixture.invalid"]
            with self.subTest(tool=tool.__name__), redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as missing:
                    tool.parse_args(base + facts[:-1])
                self.assertEqual(missing.exception.code, 2)
                with mock.patch.object(core, "_read_frozen_regular_bytes", side_effect=AssertionError("read")):
                    for extra in (["--dry-run"], ["--validation-only"], ["--runtime", "docker"], facts):
                        args = tool.parse_args(base + facts + extra)
                        with self.assertRaises(ValueError):
                            core.publisher_native_resolver(args, "public-project", None, None)
                    selected = tool.parse_args(base + facts)
                    with self.assertRaises(ValueError):
                        core.publisher_native_resolver(selected, "public-project", lambda: None, None)
                    self.assertIsNone(core.publisher_native_resolver(tool.parse_args(base), "public-project", None, None))

    def _reviewed_sync_holder_boundary(self, project, version, tested, tested_tree, tagged, approved, *, pipe=False, cli=False):
        core = SYNC.project_contract
        tag = self.git("rev-parse", "refs/tags/" + version).decode().strip()
        body = ("\n".join((
            f"[INFO] prepush_check {version} --stage push; doc /public",
            *(f"[OK] P1 {label} /public/example: tag {version} is annotated and names the ledger commit "
              f"{tagged}, the claude/http-v3.1 tip and the main tree HEAD"
              for label in ("work clone", "main tree")),
            "--- sub-tool outputs ---", "RESULT: PASS", "",
        ))).encode()
        pin = hashlib.sha256(body).hexdigest()
        expected_manifest = core.write_deployment_source_manifest(
            self.repo.parent / "sync-expected-manifest").read_bytes()
        expected = {"schema_version": 1, "source_commit": tagged, "release_id": version,
                    "project": project.name, "source_manifest_sha256": hashlib.sha256(expected_manifest).hexdigest()}
        encode = SYNC._encode_local_native_sync_carrier
        cases = (("pipe-ok", "pipe-drift", "pipe-lost-proof", "pipe-lost-release") if pipe else (
            "selected", "changed-receipt", "changed-manifest", "first-gate-red", "postfreeze-red",
            "absent", "dry-run", "validation", "docker"))
        for case in cases:
            if cli and case not in ("pipe-ok", "pipe-lost-release"):
                continue
            with self.subTest(case=case):
                events, encoded = [], []
                receipt = self.repo.parent / "public-sync-push-report.txt"
                if cli:
                    receipt.write_bytes(body)
                def gate(label, **kwargs):
                    events.append(label)
                    if cli and case == "pipe-lost-release" and label == "verify" and events.count("verify") == 3:
                        receipt.write_bytes(body + b"changed before commit\n")
                    if (case, label) in (("first-gate-red", "gate"), ("postfreeze-red", "verify")):
                        raise RuntimeError(case)
                    if case == "pipe-lost-proof" and label == "verify" and events.count("verify") == 2:
                        raise RuntimeError("synthetic normal proof expired")
                    if case != "validation":
                        approved(**kwargs)
                def select():
                    events.append("select")
                    if case == "pipe-lost-release" and events.count("select") == 2:
                        raise ValueError("synthetic release withdrawn before commit")
                    # The publisher's independently generated manifest can differ from the
                    # already frozen sender bytes. Even semantically identical JSON is not exact.
                    def changed_manifest(path):
                        path.write_bytes(expected_manifest + b"\n")
                        return path
                    with (mock.patch.object(core, "write_deployment_source_manifest", side_effect=changed_manifest)
                          if case == "changed-manifest" else nullcontext()):
                        return core._select_a11_native_release(
                            release_id=version, project=project.name, tag_object=tag,
                            tested_commit=tested, tested_tree=tested_tree, push_receipt_sha256=pin,
                            read_push_receipt=lambda: body + b"changed" if case == "changed-receipt" else body,
                            verify_normal_full=approved)
                def capture(*a, **kw):
                    raw = encode(*a, **kw)
                    self.assertEqual(kw["frozen_manifest"], expected_manifest)
                    if raw is not None:
                        encoded.append(json.loads(raw))
                    return raw
                def first_remote(args):
                    events.append("remote")
                    raise RuntimeError("offline transport sentinel")
                args = sync_args(runtime="docker" if case == "docker" else "native",
                                 dry_run=case == "dry-run", validation_only=case == "validation")
                with (ExitStack() as additional, (nullcontext() if cli else mock.patch.object(SYNC, "parse_args", return_value=args)),
                      mock.patch.object(SYNC, "validate_args"), mock.patch.object(SYNC, "resolve_project", return_value=project),
                      mock.patch.object(SYNC, "build_jobs", return_value=[]),
                      mock.patch.object(SYNC, "load_frozen_password_contract", return_value=object()),
                      mock.patch.object(SYNC, "run_predeploy_test_gate", side_effect=lambda **kw: gate("gate", **kw)),
                      mock.patch.object(SYNC, "verify_predeploy_test_approval", side_effect=lambda **kw: gate("verify", **kw)),
                      mock.patch.object(SYNC, "_encode_local_native_sync_carrier", side_effect=capture),
                      redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as diag):
                    if pipe:
                        installed = self._local_sync_transport(
                            additional, args, case, expected_manifest, expected, events)
                    else:
                        additional.enter_context(mock.patch.object(SYNC, "acquire_remote_deployment_lock",
                                                                   side_effect=first_remote))
                    if cli:
                        argv = ["sync-code.py", str(project), "fixture.invalid", "--runtime", "native",
                                "--remote-root", str(installed), "--no-sudo", "--native-a11",
                                version, tag, tested, tested_tree, str(receipt), pin]
                        with mock.patch.object(sys, "argv", argv):
                            rc = SYNC.main()
                    else:
                        rc = SYNC.main([], **({} if case == "absent" else {"approved_native_release": select}))
                self.assertEqual(int(case != "pipe-ok"), rc, diag.getvalue())
                if pipe:
                    self.assertEqual(encoded, [expected])
                    if cli:
                        self.assertEqual(events, ["gate", "verify", "verify", "local-holder", "marker", "verify"] +
                                         (["verify"] if case == "pipe-ok" else []))
                    else:
                        self.assertEqual(events, ["gate", "verify", "select", "local-holder", "marker", "verify"] +
                                         ([] if case == "pipe-lost-proof" else ["select"]))
                    slot = installed / "deployment-source-provenance.json"
                    if case == "pipe-ok":
                        self.assertEqual(json.loads(slot.read_bytes()), expected)
                        self.assertEqual(stat.S_IMODE(slot.stat().st_mode), 0o600)
                        self.assertTrue((installed / ".native-source-installed.lock").is_file())
                        self.assertFalse((installed / ".sync-code-in-progress").exists())
                    else:
                        self.assertFalse(slot.exists())
                        self.assertFalse((installed / ".native-source-installed.lock").exists())
                        self.assertTrue((installed / ".sync-code-in-progress").is_file())
                    continue
                if case in ("selected", "changed-receipt", "changed-manifest"):
                    self.assertEqual(events, ["gate", "verify", "select"] + (["remote"] if case == "selected" else []))
                    self.assertEqual(encoded, [expected] if case == "selected" else [])
                    self.assertIn({"selected": "offline transport sentinel", "changed-receipt": "retained digest",
                                   "changed-manifest": "frozen source manifest"}[case], diag.getvalue())
                elif case in ("first-gate-red", "postfreeze-red"):
                    self.assertEqual(events, ["gate"] if case == "first-gate-red" else ["gate", "verify"])
                    self.assertEqual(encoded, [])
                else:
                    self.assertEqual(events, (["remote"] if case == "dry-run" else ["gate", "verify", "remote"]))
                    self.assertIn("offline transport sentinel", diag.getvalue())
                    self.assertEqual(encoded, [])

    def _local_sync_transport(self, stack, args, case, manifest, expected, events):
        """Replace SSH/rsync and host observation, retaining the actual locked receiver/commit."""
        root = self.repo.parent / (case + "-installed")
        state = self.repo.parent / (case + "-state")
        shutil.copytree(self.repo, root, symlinks=True, ignore=shutil.ignore_patterns(".git"))
        root.chmod(0o700)
        state.mkdir(0o700)
        destination = root / SYNC.project_contract.DEPLOYMENT_SOURCE_MANIFEST_RELATIVE
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(manifest)
        destination.chmod(0o644)
        args.remote_root, args.sudo = str(root), False
        canonical = (json.dumps(expected, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
        original = SYNC.remote_deployment_lock_command
        def local_ssh(args, *, guard_source):
            remote = shlex.split(original(args, guard_source=guard_source)[-1])
            self.assertEqual(remote[:3], ["python3", "-c", SYNC.project_contract.REMOTE_GUARD_STDIN_BOOTSTRAP])
            self.assertEqual(remote[remote.index("--native-carrier-sha256") + 1], hashlib.sha256(canonical).hexdigest())
            self.assertEqual(remote[remote.index("--source-manifest-sha256") + 1], hashlib.sha256(manifest).hexdigest())
            # Retain the real length/digest-checking bootstrap and receiver parser. Only
            # substitute the owned state directory and prohibit host observation/commands.
            body, final = remote[2].rsplit("exec(code,", 1)
            self.assertEqual(final, "{'__name__':'__main__','__package__':None})\n")
            fixture = """
import functools, pathlib, subprocess, types
g = types.ModuleType('offline_sync_guard')
sys.modules[g.__name__] = g
exec(code, g.__dict__)
args = g.parser().parse_args()
state = args.root.parent / (args.root.name.removesuffix('-installed') + '-state')
assert state.is_dir() and args.holder and not args.payload and args.runtime == 'native'
def forbidden(*args, **kw):
    raise AssertionError('no host operations in local receiver')
g.quiesce_for_source_update = lambda *a, **kw: False
subprocess.run = subprocess.Popen = os.kill = forbidden
g.run_lock_holder = functools.partial(g.run_lock_holder, state_root=state)
sys.exit(g.main())
"""
            events.append("local-holder")
            return [sys.executable, "-I", "-S", "-B", "-c", body + fixture, *remote[3:]]
        def marker(args, *, present):
            self.assertIs(present, True)
            self.assertFalse((root / "deployment-source-provenance.json").exists())
            (root / ".sync-code-in-progress").touch(mode=0o600)
            if case == "pipe-drift":
                self.assertIn("tools/deploy-upload-archive.py", [member["path"] for member in json.loads(manifest)["files"]])
                with (root / "tools/deploy-upload-archive.py").open("ab") as member:
                    member.write(b"\n# simulated transfer drift\n")
            events.append("marker")
        def zero_data_changes(jobs, args):
            # Carrier-only release: unchanged payload bytes require no rsync, but the
            # holder still verifies the actual installed tree before committing provenance.
            (authority,) = jobs
            self.assertEqual(authority.label, "code:deployment-source-manifest")
            self.assertEqual(SYNC.rsync_command(authority, args)[1], "-rlptDz")
            return ()
        for name, implementation in (
                ("remote_deployment_lock_command", local_ssh),
                ("prepare_global_sync", lambda *_: SimpleNamespace(changed=False)),
                ("sync_jobs_have_changes", zero_data_changes),
                ("remote_management_placeholder_needed", lambda *_: False),
                ("ensure_remote_directories", lambda *_: None), ("set_remote_sync_marker", marker),
                ("ensure_remote_management_placeholder", lambda *_: None), ("commit_remote_global", lambda *_: None)):
            stack.enter_context(mock.patch.object(SYNC, name, side_effect=implementation))
        stack.enter_context(mock.patch.object(SYNC, "run_job", side_effect=AssertionError("no transfers expected")))
        return root

    def test_local_deploy_archive_applies_same_selected_native_bytes_without_transport_hint(self):
        self._exercise_approved_native_package(receive=True, ordinary_versions=True, local_install=True)

    def _exercise_approved_native_package(self, *, receive, ordinary_versions=False, public_route=None, reviewed_a11=None, local_install=False):
        """Producer boundary only: no remote, actual release proof, installation or version claim."""
        from test_cases import run_related_tests as gate
        from test_cases.test_upload_package_contract import UploadPackageContractTests

        base = self.repo
        self.repo, day0, project = UploadPackageContractTests._minimal_package_workspace(base)
        version_paths = (
            "infiniband/bringup/xdr-upgrade/upgrade.py",
            "infiniband/bringup/xdr-initial-setup/initial-setup.py",
            "tools/fleet_ssh.py", "tools/operator_identity.py", "tools/ssh_key_preparation.py",
        ) if ordinary_versions else ()
        if receive:
            # Only publicly known source code/fixture inputs; the receiver never executes tar content.
            for name in ("monitor", "ethernet", "infiniband", "nvlink"):
                (self.repo / name).mkdir(exist_ok=True)
            for leaf in ("deploy-upload-archive.py", "deployment_prewrite_guard.py"):
                shutil.copyfile(TOOLS / leaf, self.repo / "tools" / leaf)
            for rel in version_paths:
                (self.repo / rel).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(TOOLS.parent / rel, self.repo / rel)
        self.git("init", "--quiet", "--template=")
        ledger = self.repo / self.LEDGER
        ledger.parent.mkdir()
        ledger.write_text("{}\n", encoding="ascii")
        lock = self.repo / gate.CONTAINER_TOPLEVEL_LOCK_RELATIVE
        lock.write_text("# Public mock package dependency lock\n", encoding="ascii")
        impact = ledger.parent / "public-impact.json"
        impact.write_text('{"fixture":"inert source-only exercise"}\n', encoding="ascii")
        self.git("add", "--", ".")
        self.git("commit", "--quiet", "-m", "synthetic source before full-proof ledger")
        tested = self.git("rev-parse", "HEAD").strip().decode()
        tested_tree = self.git("rev-parse", "HEAD^{tree}").strip().decode()
        paths = self.git("ls-files", "-z").decode().rstrip("\0").split("\0")

        def snapshot():
            # Every fixture source byte is bound; the changing ledger is not a source input.
            def digest(path):
                data = os.fsencode(os.readlink(path)) if path.is_symlink() else path.read_bytes()
                return hashlib.sha256(data).hexdigest()
            return gate.Snapshot(digest(impact), {}, {}, {
                p: digest(self.repo / p) for p in paths if p != self.LEDGER
            })

        snap = snapshot()
        env = {"container_toplevel_lock_sha256": snap.support[lock.name], "fixture": "public simulation"}
        result = gate.snapshot_as_json(snap)
        result["full_suite_attestation"] = gate.full_suite_attestation(snap, environment=env)
        ledger.write_text(json.dumps(result, sort_keys=True) + "\n", encoding="ascii")
        self.git("add", "--", self.LEDGER)
        self.git("commit", "--quiet", "-m", "synthetic ledger only")
        tagged = self.git("rev-parse", "HEAD").strip().decode()
        label = "v3.1.4" if reviewed_a11 else "v3.1.10"  # Isolated synthetic repository only.
        self.git("tag", "-a", "synthetic-release", tagged, "-m", "Not a version tag")
        self.assertTrue(_private_ledger_commit_pair_matches(
            _PrototypeReleaseIntent(label, project.name, tagged, tested, tested_tree), self.git))

        calls = []
        def approved(*, validation_only=False):
            self.assertIs(validation_only, False)
            current = snapshot()
            record = gate.load_approvals(ledger)
            self.assertFalse(gate.detect_pending(current, record).any())
            with mock.patch.object(gate, "full_suite_environment", return_value=env):
                self.assertTrue(gate.full_suite_attestation_is_current(current, record["full_suite_attestation"]))
            calls.append("proof")
            # The normal sender receives only success, not an invented release argument.

        def fixture_manifest(dst):
            files = [{"path": p, "type": "file", "target": None, "sha256": snap.support[p]}
                     for p in ("tools/deployment_prewrite_guard.py", "tools/deploy-upload-archive.py", *version_paths)]
            dst.write_text(json.dumps({"schema_version": 1, "files": files}) + "\n", encoding="ascii")
            return dst

        def inspect_instead_of_network(args, frozen, *, expected_sha256):
            self.assertEqual(args.runtime, "native")
            self.assertEqual(hashlib.sha256(frozen.read_bytes()).hexdigest(), expected_sha256)
            self.assertEqual(calls, ["proof", "proof"])
            with tarfile.open(frozen, "r:gz") as tar:
                self.assertNotIn("deployment-source-provenance.json",
                                 {item.name.removeprefix("./") for item in tar.getmembers()},
                                 "local tag + gate rc alone cannot authorize reported provenance")
            calls.append("no claim")

        with (mock.patch.multiple(UPLOAD.package_core, ROOT=self.repo, DAY0=day0,
                TOOLS_DIR=self.repo / "tools", MANIFEST=self.repo / "ztp/.setup_manifest",
                DEPLOYMENT_PREWRITE_GUARD=self.repo / "tools/deployment_prewrite_guard.py"),
              mock.patch.object(UPLOAD, "ROOT", self.repo),
              (nullcontext() if receive else mock.patch.object(
                  UPLOAD.package_core, "write_deployment_source_manifest", side_effect=fixture_manifest)),
              mock.patch.object(UPLOAD, "run_predeploy_test_gate", side_effect=approved),
              mock.patch.object(UPLOAD, "verify_predeploy_test_approval", side_effect=approved),
              mock.patch.object(UPLOAD, "upload", side_effect=inspect_instead_of_network),
              mock.patch.object(tempfile, "tempdir", str(base))):
            def send(output, **trusted_call):
                return UPLOAD.main([str(project), "fixture.invalid", "--runtime", "native",
                                    "--exclude-apps", "--output", str(base / output)], **trusted_call)
            if not reviewed_a11:
                self.assertEqual(send("not-a-release.tar.gz"), 0)
                self.assertEqual(calls, ["proof", "proof", "no claim"])
                calls.clear()
            self.git("tag", "-a", label, tagged, "-m", "Synthetic annotated version tag; no product release")
            self.assertEqual(self.git("cat-file", "-t", "refs/tags/" + label), b"tag\n")
            self.assertEqual(self.git("rev-parse", "refs/tags/" + label + "^{commit}").strip().decode(), tagged)
            if reviewed_a11:
                if reviewed_a11 in ("sync-holder", "sync-held-pipe", "cli-sync"):
                    self._reviewed_sync_holder_boundary(project, label, tested, tested_tree, tagged, approved,
                                                       pipe=reviewed_a11 != "sync-holder", cli=reviewed_a11 == "cli-sync")
                    return
                self._reviewed_a11_public_send(base, project, label, tested, tested_tree, tagged,
                                              selected=reviewed_a11 == "selected", cli=reviewed_a11 in ("cli-senders","cli-install"),
                                              replace_output=reviewed_a11 == "cli-replaced-output", install=reviewed_a11=="cli-install")
                return
            self.assertEqual(send("snapshot.tar.gz"), 0)
            self.assertEqual(calls, ["proof", "proof", "no claim"])
            # The caller below simulates the explicit, approved release selection;
            # it is neither an archive member nor something discovered from the local tag.
            staged_manifest = UPLOAD.package_core.write_deployment_source_manifest(base / "expected-manifest")
            manifest_sha = hashlib.sha256(staged_manifest.read_bytes()).hexdigest()
            context = UPLOAD.package_core._ApprovedNativeUploadSnapshot(
                release_id=label, tag_object=self.git("rev-parse", "refs/tags/" + label).strip().decode(),
                source_commit=tagged, tested_commit=tested, tested_tree=tested_tree,
                project=project.name, source_manifest_sha256=manifest_sha)

            if public_route is not None:
                # The status gate is only success/exception. Even a valid-looking
                # resolver returned there is not release selection. Only an explicit
                # trusted in-process caller may supply the positive value.
                # The code under test is main -> actual packager -> actual frozen tar.
                # Stop at first external direct-send / local bundle publication boundary.
                self.assertIn(public_route, ("direct", "relay"))
                observed = []
                def examine(frozen, digest, has_authority):
                    self.assertEqual(hashlib.sha256(frozen.read_bytes()).hexdigest(), digest)
                    with tarfile.open(frozen, "r:gz") as incoming:
                        members = incoming.getmembers()
                        carrier = [m for m in members if m.name.removeprefix("./") ==
                                   "deployment-source-provenance.json"]
                        self.assertEqual(len(carrier), int(has_authority),
                            "ordinary sender must forward only independently selected release context")
                        if has_authority:
                            self.assertTrue(carrier[0].isfile())
                            facts = json.loads(incoming.extractfile(carrier[0]).read())
                            self.assertEqual(facts, {"schema_version": 1, "source_commit": tagged,
                                "source_manifest_sha256": manifest_sha, "project": project.name,
                                "release_id": label})
                            self.assertNotEqual(facts["source_commit"], tested)
                        manifests = [m for m in members if m.name.removeprefix("./") ==
                                     "infra/docker/deployment-source-manifest.json"]
                        self.assertEqual(len(manifests), 1)
                        self.assertEqual(incoming.extractfile(manifests[0]).read(),
                                         staged_manifest.read_bytes())
                    observed.append((public_route, has_authority))

                def invoke(selected, *, gate_value):
                    calls.clear()
                    def select_current():
                        approved()  # The same pinned synthetic proof; check it on each resolve.
                        return context
                    def admit():
                        approved()
                        # DEFAULT preserves Mock's ordinary implicit return value.
                        return select_current if gate_value == "unselected-callable" else mock.DEFAULT
                    def direct(args, frozen, *, expected_sha256):
                        self.assertEqual(public_route, "direct")
                        self.assertEqual(args.runtime, "native")
                        examine(frozen, expected_sha256, selected)
                    def relay(destination, frozen, *, project_name, runtime, expected_archive_sha256):
                        self.assertEqual(public_route, "relay")
                        self.assertEqual((project_name, runtime), (project.name, "native"))
                        examine(frozen, expected_archive_sha256, selected)
                        return destination
                    with (mock.patch.object(UPLOAD, "run_predeploy_test_gate", side_effect=admit) as proof_gate,
                          mock.patch.object(UPLOAD, "upload", side_effect=direct),
                          mock.patch.object(UPLOAD, "publish_relay_bundle", side_effect=relay)):
                        trusted_call = {"approved_native_release": select_current} if selected else {}
                        suffix = str(selected) + "-" + gate_value
                        if public_route == "direct":
                            rc = send("cli-" + suffix + ".tar.gz", **trusted_call)
                        else:
                            rc = UPLOAD.main([str(project), "--runtime", "native",
                                "--relay-bundle", str(base / ("bundle-" + suffix))], **trusted_call)
                    self.assertEqual(rc, 0)
                    proof_gate.assert_called_once_with()
                    proof_gate.return_value.assert_not_called()
                    self.assertGreaterEqual(calls.count("proof"), 2)
                invoke(False, gate_value="unselected-callable")
                invoke(False, gate_value="default-mock")
                invoke(True, gate_value="default-mock")
                self.assertEqual(observed, [(public_route, False), (public_route, False), (public_route, True)])
                return

            def build(name, resolve, runtime="native", kind="upload"):
                args = UPLOAD.parse_args([str(project), "fixture.invalid", "--runtime", runtime,
                                          "--exclude-apps", "--output", str(base / name)])
                UPLOAD.resolve_apps_policy(args)
                return UPLOAD.package_core.create_package(
                    args, day0_all=False, artifact_kind=kind, approved_native_release=resolve)

            def approved_context():
                approved()
                return context

            # Even on the authorized path a stale checkout leaf is not a source of carrier bytes.
            (self.repo / "deployment-source-provenance.json").write_bytes(b'{"stale":true}\n')
            output = build("approved.tar.gz", approved_context)
            if local_install:
                self._exercise_local_native_deploy(base, output, context, version_paths[:2])
                return
            if receive:
                self._receive_approved_native_package(base, output, context, version_paths=version_paths)
                return
            with tarfile.open(output, "r:gz") as tar:
                self.assertEqual(sum(m.name.removeprefix("./") == "deployment-source-provenance.json"
                                     for m in tar.getmembers()), 1)
                names = {item.name.removeprefix("./"): item for item in tar.getmembers()}
                self.assertEqual(tar.extractfile(names["infra/docker/deployment-source-manifest.json"]).read(),
                                 staged_manifest.read_bytes())
                self.assertEqual(json.load(tar.extractfile(names["deployment-source-provenance.json"])), {
                    "schema_version": 1, "source_commit": tagged, "release_id": label,
                    "project": project.name, "source_manifest_sha256": manifest_sha})
            for field, bad in (("tag_object", tested), ("source_commit", tested), ("tested_tree", tagged),
                               ("project", "other-project"), ("source_manifest_sha256", "a" * 64)):
                with self.subTest(field=field), self.assertRaises(ValueError):
                    build("refused.tar.gz", lambda: context._replace(**{field: bad}))
                self.assertFalse((base / "refused.tar.gz").exists())
            revoked = mock.Mock(side_effect=[context, None])
            with self.assertRaises(ValueError):
                build("revoked.tar.gz", revoked)
            self.assertFalse((base / "revoked.tar.gz").exists())
            for rt, kind in (("docker", "upload"), ("native", "preview")):
                with self.subTest(runtime=rt, kind=kind), self.assertRaises(ValueError):
                    build("wrong-mode.tar.gz", lambda: context, rt, kind)
                self.assertFalse((base / "wrong-mode.tar.gz").exists())
            (self.repo / "tools/deployment_prewrite_guard.py").write_bytes(b"# synthetic drift\n")
            with self.assertRaisesRegex(ValueError, "managed archive"):
                build("drift.tar.gz", lambda: context)
            self.assertFalse((base / "drift.tar.gz").exists())

    def _exercise_local_native_deploy(self, base, output, context, version_paths):
        from test_cases.test_deploy_upload_archive import load_installer
        from dataclasses import replace
        installer = load_installer()
        expected_fields = dict(source_commit=context.source_commit, source_manifest_sha256=context.source_manifest_sha256,
                               release_id=context.release_id, project=context.project)
        self.assertNotEqual(os.geteuid(), 0)
        with UPLOAD.frozen_archive_for_upload(output) as (frozen, publisher_sha):
            # Publisher freezes the expectation before either receiver obtains the file.
            expected = installer._NativeReleaseAuthority(archive_sha256=publisher_sha, **expected_fields)
            copies = [base/"source-a.tar.gz", base/"opaque-copy.bin"]
            for path in copies:
                shutil.copyfile(frozen, path)
                path.chmod(0o600)
        for i, incoming in enumerate(copies):
            scope = base / ("owned-install-" + str(i))
            root, state = scope/"live", scope/"state"
            for directory in (scope, root, state):
                directory.mkdir(mode=0o700)
            options = dict(root=root, owned_native_state=state, required_uid=os.geteuid(),
                           installer_path=Path(installer.__file__), verify_only=False,
                           python_executable=sys.executable,
                           guard_environment={"PATH":"/usr/bin:/bin", "TMPDIR":str(scope),
                                              "HOME":str(scope), "PYTHONDONTWRITEBYTECODE":"1"})
            for runtime, bad in (("native", None), ("docker", expected),
                                 ("native", replace(expected, archive_sha256="0"*64))):
                with self.subTest(transport=i, rejected=runtime, has_release=bad is not None):
                    with self.assertRaises(installer.InstallError):
                        installer.deploy_archive(incoming, runtime=runtime, expected_native_release=bad, **options)
                    self.assertEqual(list(root.iterdir()), [])
                    self.assertEqual(list(state.iterdir()), [])
            result = installer.deploy_archive(incoming, runtime="native", expected_native_release=expected, **options)
            self.assertEqual((result.project, result.archive_sha256, result.next_runtime),
                             (context.project, publisher_sha, "native"))
            committed = root / "deployment-source-provenance.json"
            self.assertEqual(json.loads(committed.read_bytes()), {"schema_version":1, **expected_fields})
            self.assertEqual(committed.read_bytes(), (state/"committed-native-source.json").read_bytes())
            self.assertFalse((root/".sync-code-in-progress").exists())
            self.assertNotEqual(context.source_commit, context.tested_commit)
            self.assertEqual(len(version_paths), 2)
            for rel in version_paths:
                shown = subprocess.check_output(
                    [sys.executable, "-I", "-S", "-B", str(root / rel), "--version"],
                    cwd=scope, env={"PATH": "/usr/bin:/bin", "HOME": str(scope)},
                    stdin=subprocess.DEVNULL, timeout=20, text=True).strip()
                self.assertTrue(shown.endswith("(source commit " + context.source_commit + ")"), shown)
                self.assertNotIn(context.tested_commit, shown)

    def _receive_approved_native_package(self, base, output, context, *, version_paths=()):
        from test_cases.test_deploy_upload_archive import load_installer
        installer, guard = load_installer(), guard_module()
        receiver = base / "receiving"
        root, state = receiver / "installed", receiver / "state"
        for p in (receiver, root, state):
            p.mkdir(mode=0o700)
        arrived = receiver / "opaque-payload.tar.gz"
        fields = dict(project=context.project, source_commit=context.source_commit, release_id=context.release_id,
                      source_manifest_sha256=context.source_manifest_sha256)
        with UPLOAD.frozen_archive_for_upload(output) as (frozen, publisher_sha):
            # The sending side fixes the expected digest BEFORE delivering the bytes.
            expected = installer._NativeReleaseAuthority(archive_sha256=publisher_sha, **fields)
            wanted = guard._NativeArchiveReleaseAuthority(archive_sha256=publisher_sha, **fields)
            shutil.copyfile(frozen, arrived)
        arrived.chmod(0o600)
        with installer._verified_open_inputs(
                arrived, Path(installer.__file__), required_uid=os.geteuid(),
                verify_native_provenance=True, expected_native_release=expected) as (verified, fd, opened):
            self.assertEqual(verified.guard_source.encode("utf-8"), Path(guard.__file__).read_bytes())
            self.assertEqual((verified.archive_sha256, verified.source_manifest_sha256, verified.project),
                             (publisher_sha, context.source_manifest_sha256, context.project))
            custody = guard._commit_owned_native_archive(http_root=root, state_root=state, archive_fd=fd,
                                                        release=wanted, runtime="native")
            self.assertTrue(os.path.samestat(os.fstat(fd), opened))
        name = "committed-native-source.json"
        installed_receipt = root / "deployment-source-provenance.json"
        self.assertEqual(installed_receipt.read_bytes(), (state / name).read_bytes())
        self.assertFalse(installed_receipt.samefile(state / name))
        self.assertEqual(stat.S_IMODE(installed_receipt.stat().st_mode), 0o600)
        witness = installer._NativeInstalledProvenanceWitness(
            root_identity=custody[0], state_identity=custody[1], receipt_name=name,
            receipt_identity=custody[2], receipt_sha256=custody[3], **fields)
        with ExitStack() as files:
            rfd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
            files.callback(os.close, rfd)
            sfd = os.open(state, os.O_RDONLY | os.O_DIRECTORY)
            files.callback(os.close, sfd)
            reported = installer._read_native_installed_source_commit(
                root_path=root, root_fd=rfd, state_path=state, state_fd=sfd,
                receipt_name=name, witness=witness)
        self.assertEqual(reported, context.source_commit)
        self.assertNotEqual(reported, context.tested_commit)
        if version_paths:
            def query(rel):
                # Isolated process, ordinary installed entry, no receipt locator or release context supplied.
                return subprocess.check_output(
                    [sys.executable, "-I", "-S", "-B", str(root / rel), "--version"], cwd=receiver,
                    env={"PATH": "/usr/bin:/bin", "HOME": str(receiver)}, stdin=subprocess.DEVNULL,
                    timeout=20, text=True).strip()
            for rel in version_paths[:2]:
                with self.subTest(entry=rel):
                    self.assertIn("(source commit "+context.source_commit+")", query(rel))
                    self.assertNotIn(context.tested_commit, query(rel))
            marker = root / guard.SYNC_MARKER_NAME
            marker.touch(mode=0o600)
            for rel in version_paths[:2]:
                with self.subTest(pending=rel):
                    self.assertNotIn(context.source_commit, query(rel))
            marker.unlink()
            original = installed_receipt.read_bytes()
            good = json.loads(original)
            for label, bad in (
                ("noncanonical", original + b" "),
                ("additional-field", dict(good, comment="not authority")),
                ("other-manifest", dict(good, source_manifest_sha256="0" * 64)),
                ("other-project", dict(good, project="another-public-project")),
            ):
                installed_receipt.write_bytes(bad if isinstance(bad, bytes) else
                    (json.dumps(bad, sort_keys=True, separators=(",", ":"))+"\n").encode("ascii"))
                for rel in version_paths[:2]:
                    with self.subTest(damaged_receipt=label,entry=rel):
                        self.assertTrue(query(rel).endswith("(source commit unknown)"))
            # A stale/misplaced stamp and carrier must never execute checkout
            # or external helper code just to display a read-only version.
            installed_receipt.write_bytes(original)
            (root / ".git").mkdir()
            sentinel = receiver / "public-helper-ran"
            decoy = receiver / "public-decoy-guard.py"
            decoy.write_text("from pathlib import Path\nPath("+repr(str(sentinel))+").touch()\n"
                             "def installed_native_source_commit(_): return 'f'*40\n",encoding="ascii")
            helper = root / "tools/deployment_prewrite_guard.py"
            helper.unlink(); helper.symlink_to(decoy)
            for rel in version_paths[:2]:
                with self.subTest(untrusted_helper=rel):
                    sentinel.unlink(missing_ok=True)
                    displayed = query(rel)
                    self.assertFalse(sentinel.exists(), "--version executed the external decoy")
                    self.assertNotIn("f"*40, displayed)
                    self.assertNotIn("source commit", displayed)
            (root / ".git").rmdir()
            for rel in version_paths[:2]:
                with self.subTest(installed_tree_never_executes_helper=rel):
                    self.assertIn(context.source_commit, query(rel))
                    self.assertFalse(sentinel.exists())

    def test_wrong_tree_parent_source_or_ledger_mode_never_binds_release_identity(self):
        accepted_pair = self.intent(self.ledger_commit)
        tagged_tree = self.git("rev-parse", self.ledger_commit + "^{tree}").strip().decode("ascii")
        (self.repo / self.LEDGER).write_bytes(b'{"fixture": "other result"}\n')
        indirect_child = self.commit("not a direct child of tested", self.ledger_commit)
        dual_parents = self.commit("not a single parent", self.tested_commit, self.ledger_commit)
        mode_drift = self.commit("wrong ledger mode", self.tested_commit, chmod="+x")
        (self.repo / self.SOURCE).write_bytes(b"# not executed; synthetic changed source\n")
        source_drift = self.commit("also changes source", self.tested_commit, chmod="-x")
        for distinct in (
            accepted_pair._replace(tested_tree=tagged_tree),
            accepted_pair._replace(tested_commit="ff" * 20),
            accepted_pair._replace(tagged_commit="ff" * 20),
            self.intent(indirect_child), self.intent(dual_parents),
            self.intent(mode_drift), self.intent(source_drift),
        ):
            with self.subTest(pair=distinct):
                self.assertFalse(_private_ledger_commit_pair_matches(distinct, self.git))


class ArchiveDeploymentLockTests(unittest.TestCase):
    def test_guard_refuses_mixed_owned_install_and_sync_pin_before_either_operation(self):
        guard = guard_module()
        with tempfile.TemporaryDirectory() as directory:
            scope = Path(directory).resolve()
            root, state = scope / "live", scope / "state"
            for holder, pin in (([], "5" * 64), (["--holder"], "5" * 64), ([], "")):
                args = ["--lock", str(root / guard.DEFAULT_DEPLOYMENT_LOCK_NAME), "--root", str(root),
                        "--runtime", "native", "--archive-fd", "3", "--archive-sha256", "3" * 64,
                        "--source-manifest-sha256", "4" * 64, "--native-carrier-sha256", pin,
                        "--owned-native-install", str(state), "a" * 40, "customer", '"public"', *holder]
                err = io.StringIO()
                with self.subTest(holder=bool(holder)), redirect_stderr(err), ExitStack() as stack:
                    for entry in ("_commit_owned_native_archive", "run_locked_archive", "run_lock_holder"):
                        stack.enter_context(mock.patch.object(guard, entry, side_effect=AssertionError(entry)))
                    self.assertEqual(guard.main(args), 74)
                    self.assertIn("native sync pin cannot be combined with owned archive installation", err.getvalue())
                    self.assertEqual(list(scope.iterdir()), [])

    def test_guard_public_options_have_individual_help(self):
        missing = [
            ", ".join(action.option_strings)
            for action in guard_module().parser()._actions
            if action.option_strings and action.help is None
        ]
        self.assertEqual([], missing)

    def test_formal_upload_uses_one_private_archive_snapshot_after_approval(self):
        approved_guard = b"print('approved guard')\n"
        changed_guard = b"print('changed after snapshot')\n"

        def archive_bytes(guard_bytes):
            manifest = json.dumps({
                "schema_version": 1,
                "files": [{
                    "path": "tools/deployment_prewrite_guard.py",
                    "type": "file", "target": None,
                    "sha256": hashlib.sha256(guard_bytes).hexdigest(),
                }],
            }).encode("ascii")
            stream = io.BytesIO()
            with tarfile.open(fileobj=stream, mode="w:gz") as archive:
                for name, payload in (
                    ("./tools/deployment_prewrite_guard.py", guard_bytes),
                    ("./infra/docker/deployment-source-manifest.json", manifest),
                ):
                    member = tarfile.TarInfo(name)
                    member.size = len(payload)
                    archive.addfile(member, io.BytesIO(payload))
            return stream.getvalue()

        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "customer-upload.tar.gz"
            source.write_bytes(archive_bytes(approved_guard))
            with UPLOAD.frozen_archive_for_upload(source) as frozen:
                frozen_path, frozen_sha256 = frozen
                source.write_bytes(archive_bytes(changed_guard))
                self.assertNotEqual(
                    hashlib.sha256(source.read_bytes()).hexdigest(), frozen_sha256,
                )
                self.assertEqual(
                    approved_guard.decode("utf-8"),
                    UPLOAD.deployment_guard_source_from_archive(frozen_path),
                )
                self.assertEqual(
                    frozen_sha256, hashlib.sha256(frozen_path.read_bytes()).hexdigest(),
                )
                self.assertEqual(source.name, frozen_path.name)
                self.assertNotEqual(source.parent, frozen_path.parent)
                self.assertEqual(
                    source.parent, frozen_path.parent.parent,
                    "the full-size freeze copy must stay beside the archive, not /tmp",
                )
            self.assertFalse(frozen_path.exists())

    def test_main_freezes_archive_before_final_approval_and_uploads_snapshot(self):
        args = upload_args(deploy=False)
        args.project = "customer"
        args.dry_run = False
        args.output = Path("/tmp/customer-upload.tar.gz")
        project = Path("/tmp/customer")
        events = []

        @contextmanager
        def frozen(_archive):
            events.append("freeze-enter")
            yield Path("/private/frozen/customer-upload.tar.gz"), "a" * 64
            events.append("freeze-exit")

        def approved():
            events.append("approval-check")

        def uploaded(_args, archive, *, expected_sha256=None):
            events.append(("upload", archive, expected_sha256))
            return "/tmp/customer-upload.tar.gz"

        with mock.patch.object(
            UPLOAD, "parse_args", return_value=args,
        ), mock.patch.object(
            UPLOAD.package_core, "resolve_project", return_value=project,
        ), mock.patch.object(UPLOAD, "resolve_apps_policy"), \
                mock.patch.object(UPLOAD, "run_predeploy_test_gate"), \
                mock.patch.object(
                    UPLOAD.package_core, "create_package", return_value=args.output,
                ), mock.patch.object(
                    UPLOAD, "frozen_archive_for_upload", side_effect=frozen,
                ), mock.patch.object(
                    UPLOAD, "verify_predeploy_test_approval", side_effect=approved,
                ), mock.patch.object(
                    UPLOAD, "deployment_guard_source_from_archive",
                    return_value="# approved guard\n",
                ), mock.patch.object(
                    UPLOAD, "deployment_source_manifest_sha256_from_archive",
                    return_value="b" * 64,
                ), mock.patch.object(UPLOAD, "upload", side_effect=uploaded), \
                redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(0, UPLOAD.main([]))
        self.assertEqual(
            [
                "freeze-enter", "approval-check",
                ("upload", Path("/private/frozen/customer-upload.tar.gz"), "a" * 64),
                "freeze-exit",
            ],
            events,
        )

    def test_upload_rejects_private_snapshot_drift_before_remote_mutation(self):
        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory) / "customer-upload.tar.gz"
            archive.write_bytes(b"changed")
            args = upload_args(deploy=False)
            with mock.patch.object(UPLOAD, "remote_sha256") as remote, \
                    self.assertRaisesRegex(RuntimeError, "private archive snapshot"):
                UPLOAD.upload(args, archive, expected_sha256="a" * 64)
        remote.assert_not_called()

    @staticmethod
    def _write_archive(path: Path, members) -> None:
        with tarfile.open(path, "w:gz") as archive:
            for member, payload in members:
                if isinstance(member, str):
                    info = tarfile.TarInfo(member)
                    info.size = len(payload)
                else:
                    info = member
                archive.addfile(info, io.BytesIO(payload) if info.isfile() else None)

    @staticmethod
    def _tree_snapshot(root: Path):
        """Capture exact visible tree state without following symlinks."""
        result = {}
        if not root.exists():
            return result
        for path in sorted(root.rglob("*")):
            relative = path.relative_to(root).as_posix()
            metadata = path.lstat()
            mode = stat.S_IMODE(metadata.st_mode)
            if stat.S_ISLNK(metadata.st_mode):
                result[relative] = ("symlink", mode, os.readlink(path))
            elif stat.S_ISDIR(metadata.st_mode):
                result[relative] = ("directory", mode)
            elif stat.S_ISREG(metadata.st_mode):
                result[relative] = ("file", mode, path.read_bytes())
            else:
                result[relative] = ("other", mode)
        return result

    def _transaction_fixture(self, base: Path):
        root = base / "html"
        tools = root / "tools"
        tools.mkdir(parents=True, mode=0o755)
        (tools / "a.py").write_bytes(b"old-a\n")
        (tools / "b.py").write_bytes(b"old-b\n")
        (tools / "stale.py").write_bytes(b"old-stale\n")
        manifest = root / "infra/docker/deployment-source-manifest.json"
        manifest.parent.mkdir(parents=True)
        old_records = [
            {
                "path": f"tools/{name}.py", "type": "file", "target": None,
                "sha256": hashlib.sha256((tools / f"{name}.py").read_bytes()).hexdigest(),
            }
            for name in ("a", "b", "stale")
        ]
        old_manifest = (
            json.dumps({"schema_version": 1, "files": old_records}, sort_keys=True)
            + "\n"
        ).encode("ascii")
        manifest.write_bytes(old_manifest)

        new_payloads = {
            "tools/a.py": b"new-a\n",
            "tools/b.py": b"new-b\n",
            "newdir/new.py": b"brand-new\n",
            "implicit/deep/new.py": b"implicit-parent\n",
        }
        new_records = [
            {
                "path": name, "type": "file", "target": None,
                "sha256": hashlib.sha256(payload).hexdigest(),
            }
            for name, payload in sorted(new_payloads.items())
        ]
        new_records.append({
            "path": "aliases/a.py", "type": "symlink", "target": "../tools/a.py",
            "sha256": hashlib.sha256(new_payloads["tools/a.py"]).hexdigest(),
        })
        new_manifest = (
            json.dumps({"schema_version": 1, "files": new_records}, sort_keys=True)
            + "\n"
        ).encode("ascii")
        archive_path = base / "payload.tar.gz"
        tools_directory = tarfile.TarInfo("tools")
        tools_directory.type = tarfile.DIRTYPE
        tools_directory.mode = 0o700
        new_directory = tarfile.TarInfo("newdir")
        new_directory.type = tarfile.DIRTYPE
        new_directory.mode = 0o750
        alias = tarfile.TarInfo("aliases/a.py")
        alias.type = tarfile.SYMTYPE
        alias.linkname = "../tools/a.py"
        alias.mode = 0o777
        self._write_archive(archive_path, [
            (tools_directory, b""),
            (new_directory, b""),
            (alias, b""),
            *[(name, payload) for name, payload in new_payloads.items()],
            ("infra/docker/deployment-source-manifest.json", new_manifest),
        ])
        return root, archive_path, old_manifest, new_manifest

    def _minimal_overlay_archive(
        self, base: Path, *, extra_members=(), name: str = "minimal.tar.gz",
    ):
        payload = b"verified-source\n"
        manifest = (
            json.dumps({
                "schema_version": 1,
                "files": [{
                    "path": "tools/example.py", "type": "file", "target": None,
                    "sha256": hashlib.sha256(payload).hexdigest(),
                }],
            }, sort_keys=True) + "\n"
        ).encode("ascii")
        archive_path = base / name
        self._write_archive(archive_path, [
            ("tools/example.py", payload),
            ("infra/docker/deployment-source-manifest.json", manifest),
            *extra_members,
        ])
        return archive_path, hashlib.sha256(archive_path.read_bytes()).hexdigest(), manifest

    @staticmethod
    def _filesystem_capacity(
        available_bytes: int, *, fragment_size: int = 4096,
        files: int = 1_000_000, available_inodes: int = 1_000_000,
    ):
        return SimpleNamespace(
            f_bavail=available_bytes // fragment_size,
            f_frsize=fragment_size,
            f_files=files,
            f_favail=available_inodes,
        )

    def _old_manifest_race_fixture(self, base: Path):
        guard = guard_module()
        root = base / "html"
        manifest = root / guard.SOURCE_MANIFEST_NAME
        manifest.parent.mkdir(parents=True)
        state = base / "state"
        state.mkdir()
        record_a = {
            "path": "tools/a.py", "type": "file", "target": None,
            "sha256": hashlib.sha256(b"a\n").hexdigest(),
        }
        record_b = {
            "path": "tools/b-only.py", "type": "file", "target": None,
            "sha256": hashlib.sha256(b"untrusted\n").hexdigest(),
        }
        manifest_a = (
            json.dumps({"schema_version": 1, "files": [record_a]}, sort_keys=True)
            + "\n"
        ).encode("ascii")
        manifest_b = (
            json.dumps(
                {"schema_version": 1, "files": [record_a, record_b]},
                sort_keys=True,
            ) + "\n"
        ).encode("ascii")
        manifest.write_bytes(manifest_a)
        owner = {
            "schema_version": 2,
            "runtime": "docker",
            "http_root": os.fspath(root),
            "source_manifest_sha256": hashlib.sha256(manifest_a).hexdigest(),
        }
        (state / guard.DEPLOYMENT_OWNER_NAME).write_text(
            json.dumps(owner, sort_keys=True) + "\n", encoding="ascii",
        )
        return guard, root, state, manifest, manifest_a, manifest_b

    def test_old_manifest_leaf_replacement_never_mixes_a_digest_with_b_records(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            guard, root, state, manifest, manifest_a, manifest_b = (
                self._old_manifest_race_fixture(base)
            )
            replacement = base / "manifest-b"
            replacement.write_bytes(manifest_b)
            manifest_inode = manifest.stat().st_ino
            original_read = guard.os.read
            replaced = False

            def replace_after_a_was_read(descriptor, count):
                nonlocal replaced
                result = original_read(descriptor, count)
                if (
                    not replaced
                    and not result
                    and os.fstat(descriptor).st_ino == manifest_inode
                ):
                    os.replace(replacement, manifest)
                    replaced = True
                return result

            records = None
            with mock.patch.object(guard.os, "read", side_effect=replace_after_a_was_read):
                try:
                    records = guard.begin_source_update(
                        root, state, hashlib.sha256(b"next").hexdigest(),
                    )
                except guard.GuardError:
                    pass
            self.assertTrue(replaced, "the exact A-to-B replacement was not exercised")
            if records is not None:
                self.assertNotIn("tools/b-only.py", records)
            pending = state / guard.PENDING_SOURCE_UPDATE_NAME
            if pending.exists():
                pending_paths = {
                    record["path"]
                    for record in json.loads(pending.read_text(encoding="ascii"))["files"]
                }
                self.assertNotIn("tools/b-only.py", pending_paths)
            self.assertEqual(hashlib.sha256(manifest_a).hexdigest(), (
                json.loads((state / guard.DEPLOYMENT_OWNER_NAME).read_text(encoding="ascii"))
                ["source_manifest_sha256"]
            ))

    def test_old_manifest_parent_detach_never_mixes_a_digest_with_b_records(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            guard, root, state, manifest, _manifest_a, manifest_b = (
                self._old_manifest_race_fixture(base)
            )
            manifest_inode = manifest.stat().st_ino
            original_read = guard.os.read
            detached = base / "detached-docker"
            replaced = False

            def detach_parent_after_a_was_read(descriptor, count):
                nonlocal replaced
                result = original_read(descriptor, count)
                if (
                    not replaced
                    and not result
                    and os.fstat(descriptor).st_ino == manifest_inode
                ):
                    manifest.parent.rename(detached)
                    manifest.parent.mkdir()
                    manifest.write_bytes(manifest_b)
                    replaced = True
                return result

            records = None
            with mock.patch.object(guard.os, "read", side_effect=detach_parent_after_a_was_read):
                try:
                    records = guard.begin_source_update(
                        root, state, hashlib.sha256(b"next").hexdigest(),
                    )
                except guard.GuardError:
                    pass
            self.assertTrue(replaced, "the manifest-parent detach was not exercised")
            if records is not None:
                self.assertNotIn("tools/b-only.py", records)
            pending = state / guard.PENDING_SOURCE_UPDATE_NAME
            if pending.exists():
                self.assertNotIn(
                    "tools/b-only.py",
                    {record["path"] for record in json.loads(
                        pending.read_text(encoding="ascii"),
                    )["files"]},
                )
            self.assertFalse(hasattr(guard, "_manifest_digest"))
            self.assertFalse(hasattr(guard, "_manifest_records"))

    def test_b_only_record_from_manifest_replacement_can_never_authorize_pruning(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            guard, root, state, manifest, manifest_a, manifest_b = (
                self._old_manifest_race_fixture(base)
            )
            tools = root / "tools"
            tools.mkdir()
            (tools / "a.py").write_bytes(b"a\n")
            b_only = tools / "b-only.py"
            b_only.write_bytes(b"untrusted\n")
            replacement = base / "manifest-b"
            replacement.write_bytes(manifest_b)
            manifest_inode = manifest.stat().st_ino
            original_read = guard.os.read
            replaced = False

            def replace_after_a_was_read(descriptor, count):
                nonlocal replaced
                result = original_read(descriptor, count)
                if (
                    not replaced and not result
                    and os.fstat(descriptor).st_ino == manifest_inode
                ):
                    os.replace(replacement, manifest)
                    replaced = True
                return result

            old_records = None
            with mock.patch.object(guard.os, "read", side_effect=replace_after_a_was_read):
                try:
                    old_records = guard.begin_source_update(
                        root, state, hashlib.sha256(b"next").hexdigest(),
                    )
                except guard.GuardError:
                    pass
            self.assertTrue(replaced)
            if old_records is not None:
                manifest.write_bytes(manifest_a)
                guard._finalize_live_source_update(
                    root, state, old_records, docker_managed=False,
                )
            self.assertEqual(b"untrusted\n", b_only.read_bytes())

    def test_tiny_file_bomb_uses_allocated_blocks_and_namespace_budget(self):
        guard = guard_module()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            archive_path = base / "tiny-bomb.tar.gz"
            self._write_archive(
                archive_path,
                [(f"tiny/{index:05d}", b"x") for index in range(20_001)],
            )
            digest = hashlib.sha256(archive_path.read_bytes()).hexdigest()
            # The old byte-sum gate admitted this exact value: compressed data
            # plus 20,001 logical bytes and 64 MiB.  A 4 KiB filesystem needs
            # over 81 MiB for file blocks alone, before namespace allowance.
            filesystem = self._filesystem_capacity(67_129_344)
            with mock.patch.object(
                guard.os, "fstatvfs", return_value=filesystem,
            ), self.assertRaisesRegex(
                guard.GuardError, "capacity|space|blocks",
            ):
                staging, _members = guard._extract_archive_staging(
                    archive_path, digest,
                )
                shutil.rmtree(staging, ignore_errors=True)

    def test_capacity_formula_counts_rounded_files_and_every_unique_node(self):
        guard = guard_module()
        tiny = SimpleNamespace(size=1)
        block = SimpleNamespace(size=4096)
        empty = SimpleNamespace(size=0)
        directory = SimpleNamespace(size=0)
        symlink = SimpleNamespace(size=0)
        members = [
            (tiny, ("tree", "tiny"), "file"),
            (block, ("tree", "block"), "file"),
            (empty, ("empty",), "file"),
            (directory, ("directory",), "dir"),
            (symlink, ("tree", "alias"), "symlink"),
        ]
        # Unique payload nodes are tree, its three leaves, empty, and directory
        # (6), plus one private staging directory supplied by the caller.
        expected_nodes = 7
        expected_bytes = (
            2 * 4096 + expected_nodes * 16_384 + 64 * 1024 * 1024
        )
        self.assertEqual(
            (expected_bytes, expected_nodes + 4096),
            guard._deployment_capacity_budget(
                members, 4096, extra_nodes=1,
            ),
        )

    def test_zero_size_nodes_still_consume_inode_and_namespace_budget(self):
        guard = guard_module()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            archive_path = base / "zero-nodes.tar.gz"
            directory_member = tarfile.TarInfo("tree")
            directory_member.type = tarfile.DIRTYPE
            directory_member.mode = 0o755
            empty_file = tarfile.TarInfo("tree/empty")
            empty_file.size = 0
            alias = tarfile.TarInfo("tree/alias")
            alias.type = tarfile.SYMTYPE
            alias.linkname = "empty"
            self._write_archive(archive_path, [
                (directory_member, b""), (empty_file, b""), (alias, b""),
            ])
            digest = hashlib.sha256(archive_path.read_bytes()).hexdigest()
            # 3 payload nodes + 1 private staging directory + 4096 reserve.
            filesystem = self._filesystem_capacity(
                256 * 1024 * 1024, files=1_000_000, available_inodes=4099,
            )
            with mock.patch.object(
                guard.os, "fstatvfs", return_value=filesystem,
            ), self.assertRaisesRegex(guard.GuardError, "inode"):
                staging, _members = guard._extract_archive_staging(
                    archive_path, digest,
                )
                shutil.rmtree(staging, ignore_errors=True)

    def test_unreported_zero_zero_inode_accounting_skips_only_inode_gate(self):
        guard = guard_module()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            archive_path = base / "dynamic-inodes.tar.gz"
            self._write_archive(archive_path, [("tree/empty", b"")])
            digest = hashlib.sha256(archive_path.read_bytes()).hexdigest()
            filesystem = self._filesystem_capacity(
                256 * 1024 * 1024, files=0, available_inodes=0,
            )
            output = io.StringIO()
            with mock.patch.object(
                guard.os, "fstatvfs", return_value=filesystem,
            ), redirect_stdout(output):
                staging, _members = guard._extract_archive_staging(
                    archive_path, digest,
                )
            shutil.rmtree(staging)
            self.assertRegex(output.getvalue(), "inode.*(unreported|skip)")

    def test_inherited_archive_fd_is_revalidated_after_complete_extraction(self):
        guard = guard_module()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            staging_parent = base / "staging"
            staging_parent.mkdir()
            archive_path, digest, _manifest = self._minimal_overlay_archive(base)
            descriptor = os.open(archive_path, os.O_RDWR)
            original_write_all = guard._write_all
            mutated = False

            def mutate_fd_after_final_member_copy(output_fd, payload, label):
                nonlocal mutated
                result = original_write_all(output_fd, payload, label)
                if "deployment-source-manifest.json" in label and not mutated:
                    os.pwrite(descriptor, b"X", 0)
                    mutated = True
                return result

            try:
                with mock.patch.object(
                    guard.tempfile, "gettempdir", return_value=os.fspath(staging_parent),
                ), mock.patch.object(
                    guard, "_write_all", side_effect=mutate_fd_after_final_member_copy,
                ), self.assertRaisesRegex(
                    guard.GuardError, "archive.*(changed|identity|digest)",
                ):
                    guard._extract_archive_staging_descriptor(descriptor, digest)
            finally:
                os.close(descriptor)
            self.assertTrue(mutated)
            self.assertEqual([], list(staging_parent.iterdir()))

    def test_unbound_native_carrier_in_direct_receiver_refuses_before_any_staging(self):
        guard = guard_module()

        class ReachedStaging(AssertionError):
            pass

        owned = Path(os.environ["HTTP_TEST_OWNED_ROOT"]).resolve(strict=True)
        with tempfile.TemporaryDirectory(dir=owned, prefix="h7-direct-receiver-order-") as directory:
            base = Path(directory).resolve(strict=True)
            self.assertEqual(owned, base.parent)
            root, state = base / "absent-live", base / "absent-state"
            literal_leaf = "deployment-source-provenance.json"
            cases = (
                ("legacy", ()),
                ("carrier", ((literal_leaf, b"{}\n"),)),
                ("implicit-carrier-tree", ((literal_leaf + "/child", b"synthetic child\n"),)),
            )
            fixtures = [(label, self._minimal_overlay_archive(base, name=label + ".tgz", extra_members=members))
                        for label, members in cases]
            with ExitStack() as isolated:
                stage = isolated.enter_context(mock.patch.object(guard.tempfile, "gettempdir", side_effect=
                    ReachedStaging("attempted extraction staging before independent authority refusal")))
                stops = [isolated.enter_context(mock.patch.object(
                    guard, name, side_effect=AssertionError("unexpected prewrite: " + name),
                )) for name in ("_live_capacity_authority", "ensure_deployment_root", "safe_lock",
                                "quiesce_for_source_update", "_write_sync_marker", "finalize_source_update")]
                for label, (source, archive_sha, manifest) in fixtures:
                    for authority in ("path", "held-fd"):
                        with self.subTest(archive=label, transport=authority), source.open("rb") as opened:
                            stage.reset_mock()
                            expected = (self.assertRaises(ReachedStaging) if label == "legacy" else
                                        self.assertRaisesRegex(guard.GuardError, "requires independent release authority"))
                            with expected:
                                guard.run_locked_archive(
                                    root / ".deployment.lock", root, source if authority == "path" else None,
                                    archive_sha, hashlib.sha256(manifest).hexdigest(), runtime="native", state_root=state,
                                    _archive_fd=opened.fileno() if authority == "held-fd" else None,
                                )
                            if label == "legacy":
                                stage.assert_called_once_with()
                            else:
                                stage.assert_not_called()
                for stop in stops:
                    stop.assert_not_called()
            self.assertFalse(root.exists())
            self.assertFalse(state.exists())

    def test_modern_receiver_never_falls_back_and_keeps_matching_proof_diagnostic_only(self):
        guard = guard_module()

        class ReachedReadOnlyCapacity(AssertionError):
            pass

        owned = Path(os.environ["HTTP_TEST_OWNED_ROOT"]).resolve(strict=True)
        with tempfile.TemporaryDirectory(dir=owned, prefix="h7-modern-receiver-order-") as directory:
            base = Path(directory).resolve(strict=True)
            self.assertEqual(owned, base.parent)
            publisher, relay = base / "publisher", base / "relay"
            publisher.mkdir(mode=0o700)
            relay.mkdir(mode=0o700)
            root, state = relay / "absent-live", relay / "absent-state"
            lock = root / ".deployment.lock"
            project = "offline-project"
            inputs = (
                (f"DAY0-Prepare/{project}/01-global.yaml", b"schema_version: 2\n"),
                (f"DAY0-Prepare/{project}/02-devices_config.csv", b"hostname\nexample\n"),
                (f"DAY0-Prepare/{project}/02-dhcp-subnet_config.csv", b"subnet\n192.0.2.0/24\n"),
            )
            legacy, _sha, manifest = self._minimal_overlay_archive(publisher, extra_members=inputs)
            manifest_sha = hashlib.sha256(manifest).hexdigest()
            intended = _PrototypeReleaseIntent("offline-release", project, "a" * 40, "b" * 40, "c" * 40)
            independent_intent = _PrototypeReleaseIntent("offline-release", "offline-project", "a" * 40,
                                                         "b" * 40, "c" * 40)
            self.assertIsNot(intended, independent_intent)
            issued = {}
            arranged = []
            for label, release_id, accept in (
                ("no-publisher-record", None, False), ("expected-carrier-missing", None, False),
                ("carrier-release-mismatch", "not-the-approved-release", False),
                ("exact-modern", "offline-release", True),
            ):
                entries = inputs
                if release_id is not None:
                    entries += (("deployment-source-provenance.json", json.dumps(dict(
                        schema_version=1, source_commit="a" * 40, project="offline-project",
                        release_id=release_id, source_manifest_sha256=manifest_sha,
                    )).encode("ascii")),)
                published, archive_sha, recorded_manifest = self._minimal_overlay_archive(
                    publisher, extra_members=entries, name=label + ".tgz",
                )
                self.assertEqual(manifest, recorded_manifest)
                # Freeze independent issuer records before the receiver copy is created.
                token = ("synthetic publisher fixture " + label).encode("ascii")
                issued[token] = _PrototypePublisherProof(independent_intent, archive_sha, manifest_sha)
                incoming = relay / published.name
                incoming.write_bytes(published.read_bytes())
                relay_sha = hashlib.sha256(incoming.read_bytes()).hexdigest()
                self.assertEqual(archive_sha, relay_sha)
                arranged.append((label, token, incoming, relay_sha, accept))
            self.assertTrue(legacy.is_file())
            record = publisher / "synthetic-release-proof.record"
            with ExitStack() as isolated:
                directory_fd = os.open(publisher, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                isolated.callback(os.close, directory_fd)
                identity = os.fstat(directory_fd)
                configured = _PrivatePublisherDirectoryBinding(
                    directory_fd, identity.st_dev, identity.st_ino, os.getuid(),
                )
                capacity = isolated.enter_context(mock.patch.object(guard, "_live_capacity_authority", side_effect=
                    ReachedReadOnlyCapacity("matching proof reached a diagnostic read-only boundary")))
                stage = isolated.enter_context(mock.patch.object(guard.tempfile, "gettempdir", side_effect=
                    AssertionError("modern release attempted a staging or legacy fallback")))
                stops = [isolated.enter_context(mock.patch.object(
                    guard, name, side_effect=AssertionError("unexpected prewrite: " + name),
                )) for name in ("ensure_deployment_root", "safe_lock", "quiesce_for_source_update",
                                "_write_sync_marker", "_apply_prepared_archive_overlay", "finalize_source_update")]
                expected_errors = {
                    "no-publisher-record": "independent publisher record is absent or disagrees",
                    "expected-carrier-missing": "provenance carrier must be a bounded regular member",
                    "carrier-release-mismatch": "provenance release_id does not match independent authority",
                }
                for label, token, incoming, relay_sha, accept in arranged:
                    with self.subTest(case=label), incoming.open("rb") as opened:
                        capacity.reset_mock()
                        if label != "no-publisher-record":
                            with record.open("xb") as stream:
                                stream.write(token)
                            record.chmod(0o600)
                        try:
                            os.lseek(opened.fileno(), 11, os.SEEK_SET)
                            expected = (self.assertRaises(ReachedReadOnlyCapacity) if accept else
                                        self.assertRaisesRegex(guard.GuardError, expected_errors[label]))
                            with expected:
                                _diagnose_private_expected_publisher_archive(
                                    guard, directory=configured, decode_fixture=issued.__getitem__, intended=intended,
                                    lock_path=lock, http_root=root, state_root=state, descriptor=opened.fileno(),
                                    archive_sha256=relay_sha, manifest_sha256=manifest_sha,
                                )
                            self.assertEqual(11, os.lseek(opened.fileno(), 0, os.SEEK_CUR))
                            if accept:
                                capacity.assert_called_once()
                            else:
                                capacity.assert_not_called()
                        finally:
                            if record.exists():
                                record.unlink()
                stage.assert_not_called()
                for stop in stops:
                    stop.assert_not_called()
            self.assertFalse(root.exists())
            self.assertFalse(state.exists())

    def test_held_native_archive_requires_independent_provenance_before_live_boundary(self):
        guard = guard_module()

        class LiveCapacityReached(AssertionError):
            pass

        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            root, state = base / "absent-live", base / "absent-state"
            staging_parent = base / "staging"
            staging_parent.mkdir(mode=0o700)
            project = "owned-example"
            inputs = (
                (f"DAY0-Prepare/{project}/01-global.yaml", b"schema_version: 2\n"),
                (f"DAY0-Prepare/{project}/02-devices_config.csv", b"hostname\nexample\n"),
                (f"DAY0-Prepare/{project}/02-dhcp-subnet_config.csv", b"subnet\n192.0.2.0/24\n"),
            )
            legacy, legacy_sha, manifest = self._minimal_overlay_archive(base, extra_members=inputs)
            manifest_sha = hashlib.sha256(manifest).hexdigest()
            carrier = json.dumps({
                "schema_version": 1,
                "source_commit": "1" * 40,
                "source_manifest_sha256": manifest_sha,
                "release_id": "synthetic-release",
                "project": project,
            }).encode("ascii")
            cases = (
                ("valid-unbound", carrier, r"native source provenance.*(independent|authority|required)"),
                ("malformed", b"{not JSON\n", r"native source provenance.*(authority|invalid|malformed|schema|JSON)"),
            )

            def run(archive, digest):
                with archive.open("rb") as received:
                    return guard.run_locked_archive(
                        root / ".deployment.lock", root, None, digest, manifest_sha,
                        runtime="native", state_root=state,
                        _ownership_target=(os.getuid(), os.getgid()), _archive_fd=received.fileno(),
                    )

            with ExitStack() as isolated:
                isolated.enter_context(mock.patch.object(guard.tempfile, "gettempdir", return_value=str(staging_parent)))
                capacity = isolated.enter_context(mock.patch.object(
                    guard, "_live_capacity_authority",
                    side_effect=LiveCapacityReached("held archive reached live capacity without provenance refusal"),
                ))
                later = (
                    "_extract_archive_staging", "ensure_deployment_root", "safe_lock", "quiesce_for_source_update",
                    "begin_source_update", "_write_sync_marker", "_apply_prepared_archive_overlay", "finalize_source_update",
                )
                stops = [isolated.enter_context(mock.patch.object(
                    guard, name, side_effect=AssertionError(f"unexpected live boundary: {name}"),
                )) for name in later]
                with self.assertRaises(LiveCapacityReached):
                    run(legacy, legacy_sha)
                capacity.assert_called_once()
                self.assertEqual([], list(staging_parent.iterdir()))
                for label, body, error in cases:
                    with self.subTest(case=label):
                        capacity.reset_mock()
                        archive, digest, same_manifest = self._minimal_overlay_archive(
                            base, name=f"{label}.tar.gz",
                            extra_members=(*inputs, ("deployment-source-provenance.json", body)),
                        )
                        self.assertEqual(manifest, same_manifest)
                        with self.assertRaisesRegex(guard.GuardError, error):
                            run(archive, digest)
                        capacity.assert_not_called()
                        self.assertEqual([], list(staging_parent.iterdir()))
                for stop in stops:
                    stop.assert_not_called()
            self.assertFalse(root.exists())
            self.assertFalse(state.exists())

    def test_held_native_archive_binds_all_independent_expectations_before_live_boundary(self):
        guard = guard_module()

        class LiveCapacityReached(AssertionError):
            pass

        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            producer, receiver = base / "producer", base / "receiver"
            producer.mkdir(mode=0o700)
            receiver.mkdir(mode=0o700)
            root, state = receiver / "absent-live", receiver / "absent-state"
            staging = receiver / "staging"
            staging.mkdir(mode=0o700)
            project = "owned-example"
            inputs = (
                (f"DAY0-Prepare/{project}/01-global.yaml", b"schema_version: 2\n"),
                (f"DAY0-Prepare/{project}/02-devices_config.csv", b"hostname\nexample\n"),
                (f"DAY0-Prepare/{project}/02-dhcp-subnet_config.csv", b"subnet\n192.0.2.0/24\n"),
            )
            legacy, legacy_sha, manifest = self._minimal_overlay_archive(producer, extra_members=inputs)
            manifest_sha = hashlib.sha256(manifest).hexdigest()
            identity = dict(
                source_commit="1" * 40, source_manifest_sha256=manifest_sha,
                release_id="synthetic-release", project=project,
            )
            carrier = json.dumps(dict(schema_version=1, **identity)).encode("ascii")
            emitted, archive_sha, emitted_manifest = self._minimal_overlay_archive(
                producer, name="published.tar.gz",
                extra_members=(*inputs, ("deployment-source-provenance.json", carrier)),
            )
            self.assertEqual(manifest, emitted_manifest)
            # The expected release record is produced and retained outside
            # the tar receiver; the guard must not infer it from the carrier.
            release_record = producer / "independent-release.json"
            release_record.write_text(json.dumps(dict(archive_sha256=archive_sha, **identity)), encoding="ascii")
            held_record_bytes = release_record.read_bytes()
            release = guard._NativeArchiveReleaseAuthority(**json.loads(held_record_bytes))
            incoming = receiver / "received.tar.gz"
            incoming.write_bytes(emitted.read_bytes())
            self.assertNotEqual(emitted.stat().st_ino, incoming.stat().st_ino)
            mutations = (
                ("archive_sha256", "2" * 64), ("source_manifest_sha256", "3" * 64),
                ("project", "other-owned-example"), ("source_commit", "4" * 40),
                ("release_id", "other-synthetic-release"),
            )

            def run(archive_fd, checksum, authority=None):
                kwargs = {} if authority is None else {"_native_release": authority}
                return guard.run_locked_archive(
                    root / ".deployment.lock", root, None, checksum, manifest_sha,
                    runtime="native", state_root=state,
                    _ownership_target=(os.getuid(), os.getgid()), _archive_fd=archive_fd, **kwargs,
                )

            with ExitStack() as isolated:
                isolated.enter_context(mock.patch.object(guard.tempfile, "gettempdir", return_value=str(staging)))
                capacity = isolated.enter_context(mock.patch.object(
                    guard, "_live_capacity_authority",
                    side_effect=LiveCapacityReached("approved fixture reached the safe pre-bootstrap boundary"),
                ))
                stops = [isolated.enter_context(mock.patch.object(
                    guard, name, side_effect=AssertionError(f"unexpected live boundary: {name}"),
                )) for name in (
                    "_extract_archive_staging", "ensure_deployment_root", "safe_lock", "quiesce_for_source_update",
                    "begin_source_update", "_write_sync_marker", "_apply_prepared_archive_overlay", "finalize_source_update",
                )]
                with legacy.open("rb") as old:
                    with self.assertRaises(LiveCapacityReached):
                        run(old.fileno(), legacy_sha)
                capacity.assert_called_once()
                self.assertEqual([], list(staging.iterdir()))

                # All authority variations use the exact same opened archive,
                # ordinary transport SHA, and independently held manifest SHA.
                with incoming.open("rb") as received:
                    fd = received.fileno()
                    with self.subTest(case="exact-independent-authority"):
                        capacity.reset_mock()
                        with self.assertRaises(LiveCapacityReached):
                            run(fd, archive_sha, release)
                        capacity.assert_called_once()
                        self.assertEqual([], list(staging.iterdir()))
                    for field, wrong in mutations:
                        with self.subTest(case=field):
                            capacity.reset_mock()
                            self.assertNotEqual(getattr(release, field), wrong)
                            with self.assertRaisesRegex(guard.GuardError, "native source provenance.*" + field):
                                run(fd, archive_sha, release._replace(**{field: wrong}))
                            capacity.assert_not_called()
                            self.assertEqual([], list(staging.iterdir()))
                for stop in stops:
                    stop.assert_not_called()
            self.assertEqual(held_record_bytes, release_record.read_bytes())
            self.assertFalse(root.exists())
            self.assertFalse(state.exists())

    def test_explicit_owned_held_native_archive_commits_receipt_only_after_success(self):
        guard = guard_module()
        owned = Path(os.environ["HTTP_TEST_OWNED_ROOT"]).resolve(strict=True)
        with tempfile.TemporaryDirectory(dir=owned, prefix="h7-native-fd-install-") as folder:
            base = Path(folder)
            project = "public-owned"
            inputs = tuple((f"DAY0-Prepare/{project}/{leaf}", body) for leaf, body in (
                ("01-global.yaml", b"schema_version: 2\n"),
                ("02-devices_config.csv", b"hostname\nleaf01\n"),
                ("02-dhcp-subnet_config.csv", b"subnet\n192.0.2.0/24\n")))
            _, _, manifest = self._minimal_overlay_archive(base, extra_members=inputs)
            fields = dict(source_commit="ab" * 20, source_manifest_sha256=hashlib.sha256(manifest).hexdigest(),
                          release_id="v3.1.10", project=project)
            carrier = dict(schema_version=1, **fields)
            archive, digest, _ = self._minimal_overlay_archive(base, name="modern.tar.gz",
                extra_members=(*inputs, ("deployment-source-provenance.json", json.dumps(carrier).encode("ascii"))))
            release = guard._NativeArchiveReleaseAuthority(archive_sha256=digest, **fields)
            for mode in ("wrong-authority", "no-authority", "docker", "final-step-failure",
                         "post-link-failure", "post-link-replacement", "success"):
                with self.subTest(mode=mode), ExitStack() as fence:
                    receiver = base / mode
                    root, state = receiver / "live", receiver / "state"
                    for path in (receiver, root, state):
                        path.mkdir(mode=0o700)
                    receipt = state / "committed-native-source.json"
                    for name in ("quiesce_for_source_update", "stop_native_ztp_monitors"):
                        fence.enter_context(mock.patch.object(guard, name, side_effect=AssertionError("host operation")))
                    fence.enter_context(mock.patch.object(guard.subprocess, "Popen", side_effect=AssertionError("host subprocess")))
                    held = fence.enter_context(archive.open("rb", buffering=0))
                    held.seek(13)
                    if mode == "final-step-failure":
                        def fail(*args, **kwargs):
                            self.assertTrue((root / guard.SYNC_MARKER_NAME).is_file())
                            raise guard.GuardError("synthetic final step refused")
                        fence.enter_context(mock.patch.object(guard, "_finish_install_marker", side_effect=fail))
                    injected = []
                    if mode.startswith("post-link-"):
                        unlink = os.unlink
                        def fail_once_after_link(path, *, dir_fd=None):
                            if (not injected and dir_fd is not None and receipt.exists()
                                    and os.path.samestat(receipt.lstat(), os.stat(path, dir_fd=dir_fd,
                                                                                follow_symlinks=False))):
                                self.assertEqual(receipt.lstat().st_nlink, 2)
                                injected.append(True)
                                if mode == "post-link-replacement":
                                    replacement = state / "public-replacement"
                                    replacement.write_bytes(b"public unrelated inode\n")
                                    os.replace(replacement, receipt)
                                raise guard.GuardError("synthetic post-link failure")
                            return unlink(path, dir_fd=dir_fd)
                        fence.enter_context(mock.patch.object(guard.os, "unlink", side_effect=fail_once_after_link))
                    selected = (release._replace(source_commit="cd" * 20) if mode == "wrong-authority"
                                else None if mode == "no-authority" else release)
                    def install():
                        return guard._commit_owned_native_archive(
                            http_root=root, state_root=state, archive_fd=held.fileno(), release=selected,
                            runtime="docker" if mode == "docker" else "native")
                    if mode == "success":
                        custody = install()
                        from test_cases.test_deploy_upload_archive import load_installer
                        reader = load_installer()
                        witness = reader._NativeInstalledProvenanceWitness(
                            root_identity=custody[0], state_identity=custody[1], receipt_name=receipt.name,
                            receipt_identity=custody[2], receipt_sha256=custody[3], **fields)
                        rfd, sfd = (os.open(p, os.O_RDONLY | os.O_DIRECTORY) for p in (root, state))
                        fence.callback(os.close, rfd)
                        fence.callback(os.close, sfd)
                        self.assertEqual(reader._read_native_installed_source_commit(
                            root_path=root, root_fd=rfd, state_path=state, state_fd=sfd,
                            receipt_name=receipt.name, witness=witness), release.source_commit)
                        self.assertEqual(json.loads(receipt.read_bytes()), carrier)
                        self.assertEqual(stat.S_IMODE(receipt.lstat().st_mode), 0o600)
                        self.assertEqual((root / "tools/example.py").read_bytes(), b"verified-source\n")
                        self.assertEqual((root / guard.SOURCE_MANIFEST_NAME).read_bytes(), manifest)
                        self.assertFalse((root / guard.SYNC_MARKER_NAME).exists())
                    else:
                        with self.assertRaises(guard.GuardError):
                            install()
                        if mode.startswith("post-link-"):
                            self.assertEqual(injected, [True])
                        if mode == "post-link-replacement":
                            self.assertEqual(receipt.read_bytes(), b"public unrelated inode\n")
                        else:
                            self.assertFalse(receipt.exists())
                        if mode == "final-step-failure" or mode.startswith("post-link-"):
                            self.assertTrue((root / guard.SYNC_MARKER_NAME).exists())
                        else:
                            self.assertEqual(list(root.iterdir()), [])
                    installed = root / "deployment-source-provenance.json"
                    if mode == "success":
                        self.assertEqual(installed.read_bytes(),receipt.read_bytes())
                        # The held archive used unsorted, spaced JSON without LF.
                        # The guard created exact canonical bytes, not an overlay copy.
                        self.assertEqual(installed.read_bytes(), (json.dumps(carrier,sort_keys=True,separators=(",",":"))+"\n").encode("ascii"))
                        self.assertNotEqual(installed.read_bytes(), json.dumps(carrier).encode("ascii"))
                        self.assertFalse(installed.samefile(receipt))
                        self.assertEqual(stat.S_IMODE(installed.stat().st_mode),0o600)
                    else:
                        self.assertFalse(installed.exists())
                    self.assertEqual(held.tell(), 13)

    def test_held_native_archive_diagnostic_stops_after_real_capacity_and_preserves_fd(self):
        import fcntl

        guard = guard_module()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            producer, receiver = base / "producer", base / "receiver"
            producer.mkdir(mode=0o700)
            receiver.mkdir(mode=0o700)
            root, state = receiver / "live", receiver / "state"
            lock = root / ".deployment.lock"
            project = "owned-project"
            inputs = (
                (f"DAY0-Prepare/{project}/01-global.yaml", b"schema_version: 2\n"),
                (f"DAY0-Prepare/{project}/02-devices_config.csv", b"hostname\nexample\n"),
                (f"DAY0-Prepare/{project}/02-dhcp-subnet_config.csv", b"subnet\n192.0.2.0/24\n"),
            )
            _legacy, _legacy_sha, manifest = self._minimal_overlay_archive(producer, extra_members=inputs)
            manifest_sha = hashlib.sha256(manifest).hexdigest()
            identity = dict(
                source_commit="a" * 40, source_manifest_sha256=manifest_sha,
                release_id="owned-release", project=project,
            )
            carrier = json.dumps(dict(schema_version=1, **identity)).encode("ascii")
            published, archive_sha, emitted_manifest = self._minimal_overlay_archive(
                producer, name="published.tar.gz",
                extra_members=(*inputs, ("deployment-source-provenance.json", carrier)),
            )
            self.assertEqual(manifest, emitted_manifest)
            release_record = producer / "independent-release.json"
            release_record.write_text(json.dumps(dict(archive_sha256=archive_sha, **identity)), encoding="ascii")
            release = guard._NativeArchiveReleaseAuthority(**json.loads(release_record.read_bytes()))
            incoming = receiver / "received.tar.gz"
            incoming.write_bytes(published.read_bytes())
            before = self._tree_snapshot(base)

            def run(fd, expected):
                return guard.run_locked_archive(
                    lock, root, None, archive_sha, manifest_sha,
                    runtime="native", state_root=state, _archive_fd=fd, _native_release=expected,
                )

            def stable_fd_identity(fd):
                metadata = os.fstat(fd)
                # Ordinary read-only verification may advance access time.
                return (metadata.st_dev, metadata.st_ino, metadata.st_mode, metadata.st_nlink,
                        metadata.st_uid, metadata.st_gid, metadata.st_size,
                        metadata.st_mtime_ns, metadata.st_ctime_ns)

            with ExitStack() as isolated:
                real_capacity = guard._live_capacity_authority
                capacity = isolated.enter_context(mock.patch.object(guard, "_live_capacity_authority",
                                                                    wraps=real_capacity))
                isolated.enter_context(mock.patch.object(
                    guard.tempfile, "mkdtemp", side_effect=AssertionError("diagnostic attempted to stage"),
                ))
                stopped = [isolated.enter_context(mock.patch.object(
                    guard, name, side_effect=AssertionError(f"unexpected live boundary: {name}"),
                )) for name in (
                    "_extract_archive_staging", "_extract_archive_staging_descriptor", "ensure_deployment_root",
                    "safe_lock", "quiesce_for_source_update", "begin_source_update", "_write_sync_marker",
                    "_apply_prepared_archive_overlay", "finalize_source_update",
                )]
                with incoming.open("rb", buffering=0) as held:
                    fd = held.fileno()
                    initial = stable_fd_identity(fd)
                    self.assertEqual(fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE, os.O_RDONLY)
                    os.lseek(fd, 17, os.SEEK_SET)
                    with self.assertRaisesRegex(
                        guard.GuardError, "^native source provenance diagnostic verified; deployment is disabled$",
                    ):
                        run(fd, release)
                    capacity.assert_called_once_with(root, mock.ANY)
                    self.assertEqual(17, os.lseek(fd, 0, os.SEEK_CUR))
                    self.assertEqual(initial, stable_fd_identity(fd))
                    capacity.reset_mock()

                    # Each mismatch is checked after reading or hashing
                    # the exact same opened archive, not an alternate path.
                    for offset, field, bad in (
                        (31, "source_manifest_sha256", "b" * 64),
                        (43, "source_commit", "c" * 40),
                        (59, "release_id", "other-release"),
                    ):
                        with self.subTest(field=field):
                            os.lseek(fd, offset, os.SEEK_SET)
                            with self.assertRaisesRegex(guard.GuardError, "native source provenance.*" + field):
                                run(fd, release._replace(**{field: bad}))
                            capacity.assert_not_called()
                            self.assertEqual(offset, os.lseek(fd, 0, os.SEEK_CUR))
                            self.assertEqual(initial, stable_fd_identity(fd))
                for stop in stopped:
                    stop.assert_not_called()
            self.assertEqual(before, self._tree_snapshot(base))
            self.assertFalse(os.path.lexists(root))
            self.assertFalse(os.path.lexists(state))
            self.assertFalse(os.path.lexists(lock))

    def test_private_native_archive_emitter_reaches_held_direct_diagnostic_only(self):
        self._prove_private_native_archive_emitter_held_direct(use_proof_selector=False)

    def test_private_publisher_selection_reaches_held_direct_diagnostic_only(self):
        self._prove_private_native_archive_emitter_held_direct(use_proof_selector=True)

    def _prove_private_native_archive_emitter_held_direct(self, *, use_proof_selector):
        import fcntl
        import socket

        guard = guard_module()
        with tempfile.TemporaryDirectory() as directory, ExitStack() as isolated:
            base = Path(directory).resolve(strict=True)
            sender, receiver = base / "publisher", base / "receiver"
            sender.mkdir(mode=0o700)
            receiver.mkdir(mode=0o700)
            root, state = receiver / "uncreated-live", receiver / "uncreated-state"
            lock = root / ".deployment.lock"
            source = b"# public synthetic fixture; never executed\n"
            project = "owned-project"
            manifest = (json.dumps({
                "schema_version": 1,
                "files": [{
                    "path": "tools/example.py", "type": "file", "target": None,
                    "sha256": hashlib.sha256(source).hexdigest(),
                }],
            }, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
            fields = dict(
                source_commit="34" * 20, source_manifest_sha256=hashlib.sha256(manifest).hexdigest(),
                project=project, release_id="independent-owned-archive-fixture",
            )
            no_process = AssertionError("private emitter/direct verification must not launch or dispatch")
            for target, name in (
                (UPLOAD.package_core, "create_package"),
                (UPLOAD, "run_predeploy_test_gate"),
                (subprocess, "run"), (subprocess, "Popen"),
                (os, "kill"), (os, "system"),
                (socket, "socket"), (socket, "create_connection"),
            ):
                isolated.enter_context(mock.patch.object(target, name, side_effect=no_process))

            published = sender / "synthetic.tar.gz"
            with tarfile.open(published, "w:gz") as archive:
                for name, payload in (
                    ("tools/example.py", source),
                    ("infra/docker/deployment-source-manifest.json", manifest),
                    (f"DAY0-Prepare/{project}/01-global.yaml", b"schema_version: 2\n"),
                    (f"DAY0-Prepare/{project}/02-devices_config.csv", b"hostname\nexample\n"),
                    (f"DAY0-Prepare/{project}/02-dhcp-subnet_config.csv", b"subnet\n192.0.2.0/24\n"),
                ):
                    member = tarfile.TarInfo(name)
                    member.size = len(payload)
                    archive.addfile(member, io.BytesIO(payload))
                UPLOAD._stage_private_native_upload_carrier(
                    archive, runtime="native", artifact_kind="upload",
                    release=UPLOAD._PrivateNativeUploadCarrierFacts(**fields),
                    frozen_manifest=manifest,
                )

            # The test publisher fixes the digest and independently selected
            # identities before the receiver copy exists; it never adopts a
            # receiver checksum or re-reads facts from the emitted carrier.
            with os.fdopen(os.open(published, os.O_RDONLY | os.O_NOFOLLOW), "rb") as frozen:
                published_bytes = frozen.read()
            release = guard._NativeArchiveReleaseAuthority(
                archive_sha256=hashlib.sha256(published_bytes).hexdigest(), **fields,
            )
            # Fixture-only context and publisher proof, fixed before the receiver
            # copy exists. Source and final tagged commits are intentionally distinct.
            if use_proof_selector:
                intended = _PrototypeReleaseIntent(
                    "independent-owned-archive-fixture", "owned-project", "34" * 20, "56" * 20, "78" * 20,
                )
                proof = _PrototypePublisherProof(
                    _PrototypeReleaseIntent(
                        fields["release_id"], project, fields["source_commit"], "56" * 20, "78" * 20,
                    ),
                    release.archive_sha256, fields["source_manifest_sha256"],
                )
                self.assertIsNot(proof.intent, intended)
            incoming = receiver / "direct.tar.gz"
            incoming.write_bytes(published_bytes)
            initial_tree = self._tree_snapshot(base)

            capacity = isolated.enter_context(mock.patch.object(
                guard, "_live_capacity_authority", wraps=guard._live_capacity_authority,
            ))
            stopped = [isolated.enter_context(mock.patch.object(
                target, name, side_effect=AssertionError(f"private direct check entered {name}"),
            )) for target, name in (
                (guard.tempfile, "mkdtemp"),
                (guard, "_extract_archive_staging"), (guard, "_extract_archive_staging_descriptor"),
                (guard, "ensure_deployment_root"), (guard, "safe_lock"),
                (guard, "quiesce_for_source_update"), (guard, "stop_native_ztp_monitors"),
                (guard, "begin_source_update"), (guard, "_write_sync_marker"),
                (guard, "_apply_prepared_archive_overlay"), (guard, "finalize_source_update"),
            )]

            def descriptor_fingerprint(fd):
                st = os.fstat(fd)
                return (
                    st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_gid,
                    st.st_nlink, st.st_size, st.st_mtime_ns, st.st_ctime_ns,
                )

            with os.fdopen(os.open(incoming, os.O_RDONLY | os.O_NOFOLLOW), "rb", buffering=0) as held:
                fd = held.fileno()
                before = descriptor_fingerprint(fd)
                self.assertEqual(os.O_RDONLY, fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE)
                if use_proof_selector:
                    release = _select_private_release_proof_prototype(
                        guard, intended=intended, publisher_proofs=(proof,),
                        observed_archive_sha256=hashlib.sha256(os.pread(fd, len(published_bytes), 0)).hexdigest(),
                        observed_manifest_sha256=hashlib.sha256(manifest).hexdigest(),
                    )
                    self.assertIsNotNone(release, "independent publisher proof must select native authority")
                wrong_sha = ("0" if release.archive_sha256[0] != "0" else "1") + release.archive_sha256[1:]
                for offset, witness, result in (
                    (17, release, r"\Anative source provenance diagnostic verified; deployment is disabled\Z"),
                    (31, release._replace(archive_sha256=wrong_sha),
                     r"\Adeployment archive SHA-256 does not match\Z"),
                ):
                    with self.subTest(offset=offset, outside_digest=witness.archive_sha256):
                        os.lseek(fd, offset, os.SEEK_SET)
                        with self.assertRaisesRegex(guard.GuardError, result):
                            guard.run_locked_archive(
                                lock, root, None, witness.archive_sha256,
                                release.source_manifest_sha256, runtime="native", state_root=state,
                                _archive_fd=fd, _native_release=witness,
                            )
                        if witness is release:
                            capacity.assert_called_once_with(root, mock.ANY)
                        else:
                            capacity.assert_not_called()
                        self.assertEqual(offset, os.lseek(fd, 0, os.SEEK_CUR))
                        self.assertEqual(before, descriptor_fingerprint(fd))
                        capacity.reset_mock()
            for probe in stopped:
                probe.assert_not_called()
            self.assertEqual(initial_tree, self._tree_snapshot(base))
            self.assertFalse(any(os.path.lexists(path) for path in (root, state, lock)))

    def test_archive_cli_path_and_inherited_fd_are_mutually_exclusive(self):
        guard = guard_module()
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as stopped:
            guard.parser().parse_args([
                "--lock", "/tmp/.deployment.lock",
                "--root", "/tmp/http-root",
                "--archive", "/tmp/upload.tar.gz",
                "--archive-fd", "9",
            ])
        self.assertEqual(2, stopped.exception.code)

    def test_staging_success_but_live_capacity_failure_precedes_live_effects(self):
        guard = guard_module()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            root = base / "html"
            root.mkdir()
            archive_path, digest, _manifest = self._minimal_overlay_archive(base)
            before = self._tree_snapshot(root)
            capacities = [
                self._filesystem_capacity(512 * 1024 * 1024),
                self._filesystem_capacity(1024),
            ]
            self.assertEqual(
                root.stat().st_dev,
                Path(tempfile.gettempdir()).resolve(strict=True).stat().st_dev,
                "this counterexample must exercise the same-filesystem peak",
            )
            with mock.patch.object(
                guard.os, "fstatvfs", side_effect=capacities,
            ) as capacity_check, mock.patch.object(
                guard, "quiesce_for_source_update",
            ) as quiesce, mock.patch.object(
                guard, "_write_sync_marker",
            ) as marker, self.assertRaisesRegex(
                guard.GuardError, "live.*(capacity|space|blocks)",
            ):
                guard.apply_archive_overlay(
                    root, archive_path, digest,
                    lock_path=root / ".deployment.lock",
                )
            quiesce.assert_not_called()
            marker.assert_not_called()
            self.assertEqual(2, capacity_check.call_count)
            self.assertEqual(before, self._tree_snapshot(root))

    def test_live_capacity_rejection_precedes_root_lock_quiesce_and_marker(self):
        guard = guard_module()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            root = base / "missing" / "html"
            archive_path, digest, manifest = self._minimal_overlay_archive(base)
            capacities = [
                self._filesystem_capacity(512 * 1024 * 1024),
                self._filesystem_capacity(1024),
            ]
            events = []

            def record(label):
                def call(*_args, **_kwargs):
                    events.append(label)
                return call

            with mock.patch.object(
                guard.os, "fstatvfs", side_effect=capacities,
            ), mock.patch.object(
                guard, "ensure_deployment_root", side_effect=record("ensure-root"),
            ), mock.patch.object(
                guard, "safe_lock", side_effect=record("lock"),
            ), mock.patch.object(
                guard, "quiesce_for_source_update", side_effect=record("quiesce"),
            ), mock.patch.object(
                guard, "_write_sync_marker", side_effect=record("marker"),
            ), mock.patch.object(
                guard, "_apply_prepared_archive_overlay", side_effect=record("apply"),
            ), self.assertRaisesRegex(
                guard.GuardError, "live-root.*(capacity|blocks)",
            ):
                guard.run_locked_archive(
                    root / ".deployment.lock", root, archive_path, digest,
                    hashlib.sha256(manifest).hexdigest(),
                )
            self.assertEqual([], events)
            self.assertFalse(root.exists())

    def test_first_install_device_change_rechecks_capacity_on_held_root_fd(self):
        guard = guard_module()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            measured = base / "measured-parent"
            root = base / "new-root"
            measured.mkdir()
            root.mkdir()
            archive_path, _digest, _manifest = self._minimal_overlay_archive(base)
            with tarfile.open(archive_path, "r:gz") as archive:
                members = guard._validated_archive_members(archive)
            measured_fd, measured_identity = guard._open_held_directory(
                measured, "test measured parent",
            )
            root_fd = os.open(root, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            root_status = os.fstat(root_fd)
            authority = (measured, measured_fd, measured_identity, 1)
            fake_root_status = SimpleNamespace(st_dev=measured_identity[0] + 1)
            original_fstat = guard.os.fstat

            def device_change(descriptor):
                if descriptor == root_fd:
                    return fake_root_status
                return original_fstat(descriptor)

            def open_root(path, label):
                self.assertEqual(root, path)
                self.assertEqual("deployment root", label)
                return root_fd, (root_status.st_dev, root_status.st_ino)

            exhausted = self._filesystem_capacity(1024)
            try:
                with mock.patch.object(
                    guard, "_open_held_directory", side_effect=open_root,
                ), mock.patch.object(
                    guard.os, "fstat", side_effect=device_change,
                ), mock.patch.object(
                    guard.os, "fstatvfs", return_value=exhausted,
                ) as capacity_check, self.assertRaisesRegex(
                    guard.GuardError, "device recheck.*(capacity|blocks)",
                ):
                    guard._recheck_live_capacity_after_root_creation(
                        root, authority, members,
                    )
                capacity_check.assert_called_once_with(root_fd)
            finally:
                # The helper owns and closes root_fd.  The authority remains
                # caller-owned until the outer transaction finishes.
                os.close(measured_fd)

    def test_root_bootstrap_allocation_failure_rolls_back_only_new_components(self):
        guard = guard_module()
        for error_number in (errno.ENOSPC, errno.EDQUOT):
            with self.subTest(error_number=error_number), tempfile.TemporaryDirectory() as directory:
                base = Path(directory).resolve()
                existing = base / "existing"
                existing.mkdir()
                root = existing / "first" / "html"
                staging_parent = base / "staging"
                staging_parent.mkdir()
                archive_path, digest, manifest = self._minimal_overlay_archive(base)
                original_mkdir = guard.os.mkdir

                def fail_root_leaf(path, mode=0o777, *args, **kwargs):
                    candidate = os.fspath(path)
                    if candidate in {"html", os.fspath(root)}:
                        raise OSError(error_number, "injected root allocation failure")
                    return original_mkdir(path, mode, *args, **kwargs)

                with mock.patch.object(
                    guard.tempfile, "gettempdir",
                    return_value=os.fspath(staging_parent),
                ), mock.patch.object(
                    guard.os, "mkdir", side_effect=fail_root_leaf,
                ), self.assertRaisesRegex(
                    guard.GuardError, "deployment root component|allocation",
                ):
                    guard.run_locked_archive(
                        root / ".deployment.lock", root, archive_path, digest,
                        hashlib.sha256(manifest).hexdigest(),
                    )
                self.assertTrue(existing.is_dir())
                self.assertFalse((existing / "first").exists())
                self.assertEqual([], list(staging_parent.iterdir()))

    def test_root_bootstrap_device_recheck_failure_rolls_back_new_components(self):
        guard = guard_module()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            existing = base / "existing"
            existing.mkdir()
            root = existing / "first" / "html"
            staging_parent = base / "staging"
            staging_parent.mkdir()
            archive_path, digest, manifest = self._minimal_overlay_archive(base)

            with mock.patch.object(
                guard.tempfile, "gettempdir",
                return_value=os.fspath(staging_parent),
            ), mock.patch.object(
                guard, "_recheck_live_capacity_after_root_creation",
                side_effect=guard.GuardError(
                    "deployment live-root device recheck has insufficient capacity",
                ),
            ) as recheck, mock.patch.object(
                guard, "safe_lock",
            ) as lock, self.assertRaisesRegex(
                guard.GuardError, "device recheck.*capacity",
            ):
                guard.run_locked_archive(
                    root / ".deployment.lock", root, archive_path, digest,
                    hashlib.sha256(manifest).hexdigest(),
                )
            recheck.assert_called_once()
            lock.assert_not_called()
            self.assertTrue(existing.is_dir())
            self.assertFalse((existing / "first").exists())
            self.assertEqual([], list(staging_parent.iterdir()))

    def test_allocation_failures_clean_staging_or_rollback_live_tree(self):
        guard = guard_module()
        for error_number in (errno.ENOSPC, errno.EDQUOT):
            with self.subTest(error_number=error_number), tempfile.TemporaryDirectory() as directory:
                base = Path(directory).resolve()
                root = base / "html"
                root.mkdir()
                staging_parent = base / "staging"
                staging_parent.mkdir()
                archive_path, digest, _manifest = self._minimal_overlay_archive(base)
                before = self._tree_snapshot(root)

                with mock.patch.object(
                    guard.tempfile, "gettempdir", return_value=os.fspath(staging_parent),
                ), mock.patch.object(
                    guard.os, "write",
                    side_effect=OSError(error_number, "injected staging allocation failure"),
                ), self.assertRaisesRegex(guard.GuardError, "stage|archive|write"):
                    guard.apply_archive_overlay(
                        root, archive_path, digest,
                        lock_path=root / ".deployment.lock",
                    )
                self.assertEqual([], list(staging_parent.iterdir()))
                self.assertEqual(before, self._tree_snapshot(root))

                live_writes = 0
                original_write_all = guard._write_all

                def fail_second_live_copy(descriptor, payload, label):
                    nonlocal live_writes
                    if label == "deployment archive member":
                        live_writes += 1
                        if live_writes == 2:
                            raise OSError(error_number, "injected live allocation failure")
                    return original_write_all(descriptor, payload, label)

                with mock.patch.object(
                    guard, "_write_all", side_effect=fail_second_live_copy,
                ), self.assertRaisesRegex(guard.GuardError, "promote|allocation|overlay"):
                    guard.apply_archive_overlay(
                        root, archive_path, digest,
                        lock_path=root / ".deployment.lock",
                    )
                self.assertEqual(2, live_writes)
                self.assertEqual(before, self._tree_snapshot(root))

    def test_direct_native_guard_rejects_bad_selected_project_rule_shapes_before_staging(self):
        """WP-7 also covers the direct archive guard, before any materialization."""
        from test_cases.native_cpld_physical_io import owned_test_root

        guard = guard_module()
        owned_root = owned_test_root()
        prefix = "DAY0-Prepare/synthetic-customer"
        selected = prefix + "/p2p-rules"
        template = "DAY0-Prepare/template/p2p-rules"
        leaf = "01-inventory.log"

        class StagingBoundaryReached(RuntimeError):
            pass

        def forbidden(*_args, **_kwargs):
            self.fail("synthetic direct guard crossed its prewrite boundary")

        def member(name, kind, target=""):
            info = tarfile.TarInfo(name)
            info.type = kind
            info.mode = 0o755 if kind == tarfile.DIRTYPE else 0o777
            info.linkname = target
            return info, b""

        for runtime, case, refused in (
            ("native", "legacy-no-project", False),
            ("native", "absent-rules", False),
            ("native", "regular", False),
            ("native", "full-air", False),
            ("native", "regular-cvt", False),
            ("native", "unlisted", True),
            ("native", "air-alias", True),
            ("native", "leaf-link", True),
            ("native", "root-link", True),
            ("native", "leaf-directory", True),
            ("docker", "root-link", False),
        ):
            with self.subTest(runtime=runtime, case=case), tempfile.TemporaryDirectory(
                prefix="p10-direct-guard-rules-", dir=owned_root,
            ) as name:
                owned = Path(name)
                self.assertEqual((owned.parent, owned.resolve(strict=True)), (owned_root, owned))
                mode = owned.lstat()
                self.assertEqual((mode.st_uid, stat.S_IMODE(mode.st_mode)), (os.geteuid(), 0o700))
                staging_parent = owned / "synthetic-stage-parent"
                staging_parent.mkdir(mode=0o700)
                target = owned / "untouched-synthetic-target"
                extras = []
                if case != "legacy-no-project":
                    extras.extend((
                        (prefix + "/01-global.yaml", b"schema_version: 2\n"),
                        (prefix + "/02-devices_config.csv", b"hostname,type\nexample-leaf,eth\n"),
                        (prefix + "/02-dhcp-subnet_config.csv", b"subnet,netmask\n"),
                        member(template, tarfile.DIRTYPE),
                        (template + "/" + leaf, b"# neutral synthetic rule\n"),
                    ))
                if case == "root-link":
                    extras.append(member(selected, tarfile.SYMTYPE, "../template/p2p-rules"))
                elif case in ("regular", "full-air", "regular-cvt", "unlisted", "air-alias", "leaf-link", "leaf-directory"):
                    extras.append(member(selected, tarfile.DIRTYPE))
                    name = {"regular-cvt": "cvt-template.xlsx", "full-air": "air-template.json", "air-alias": "air-template.json",
                            "unlisted": "unlisted-seventh.json"}.get(case, leaf)
                    rule = selected + "/" + name
                    if case in {"regular", "full-air", "regular-cvt", "unlisted"}:
                        extras.append((rule, b"# distinct user-maintained rule\n"))
                    elif case in {"leaf-link", "air-alias"}:
                        extras.append(member(rule, tarfile.SYMTYPE, "../../template/p2p-rules/" + leaf))
                    else:
                        extras.append(member(rule, tarfile.DIRTYPE))
                archive, digest, manifest = self._minimal_overlay_archive(owned, extra_members=extras)
                archive.chmod(0o600)
                opened = []

                def stop_at_staging(path, label):
                    self.assertEqual(path, staging_parent)
                    self.assertEqual(label, "deployment extraction staging parent")
                    opened.append(path)
                    raise StagingBoundaryReached

                def preflight():
                    return guard.run_locked_archive(
                        target / ".deployment.lock", target, archive, digest,
                        hashlib.sha256(manifest).hexdigest(), runtime=runtime,
                        state_root=owned / "untouched-synthetic-state",
                    )

                with ExitStack() as fence:
                    fence.enter_context(mock.patch.object(
                        guard.tempfile, "gettempdir", return_value=os.fspath(staging_parent)))
                    fence.enter_context(mock.patch.object(guard.tempfile, "mkdtemp", new=forbidden))
                    fence.enter_context(mock.patch.object(guard, "_open_held_directory", new=stop_at_staging))
                    for method in ("ensure_deployment_root", "safe_lock", "quiesce_for_source_update",
                                   "_write_sync_marker", "_apply_prepared_archive_overlay"):
                        fence.enter_context(mock.patch.object(guard, method, new=forbidden))
                    for method in ("run", "Popen"):
                        fence.enter_context(mock.patch.object(guard.subprocess, method, new=forbidden))
                    if refused:
                        try:
                            preflight()
                        except StagingBoundaryReached:
                            self.fail(f"Native {case} passed member preflight and reached staging")
                        except guard.GuardError as error:
                            self.assertRegex(str(error), r"(?i)(p2p-rules|p2p rule)")
                        else:
                            self.fail(f"Native {case} was not refused")
                        self.assertEqual(opened, [])
                    else:
                        with self.assertRaises(StagingBoundaryReached):
                            preflight()
                        self.assertEqual(opened, [staging_parent])
                self.assertFalse(target.exists())
                self.assertFalse((owned / "untouched-synthetic-state").exists())
                self.assertEqual(list(staging_parent.iterdir()), [])

    def test_reserved_custom_lock_rejects_before_every_side_effect_boundary(self):
        guard = guard_module()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            root = base / "missing-live"
            cases = (
                ".custom.lock", ".custom.lock/child", ".deployment.lock",
                ".payload.http-ztp-new-0123456789abcdef01234567",
                "nested/../.custom.lock",
            )
            for index, reserved in enumerate(cases):
                with self.subTest(reserved=reserved):
                    archive_path, digest, manifest = self._minimal_overlay_archive(
                        base,
                        name=f"reserved-order-{index}.tar.gz",
                        extra_members=((reserved, b"attacker\n"),),
                    )
                    events = []

                    def recorded(label, result=None):
                        def call(*_args, **_kwargs):
                            events.append(label)
                            return result
                        return call

                    with mock.patch.object(
                        guard.tempfile, "mkdtemp", side_effect=recorded("mkdtemp"),
                    ), mock.patch.object(
                        guard, "ensure_deployment_root", side_effect=recorded("ensure"),
                    ), mock.patch.object(
                        guard, "safe_lock", side_effect=recorded("lock"),
                    ), mock.patch.object(
                        guard, "quiesce_for_source_update", side_effect=recorded("quiesce"),
                    ), mock.patch.object(
                        guard, "_write_sync_marker", side_effect=recorded("marker"),
                    ), mock.patch.object(
                        guard, "_apply_prepared_archive_overlay", side_effect=recorded("apply"),
                    ), self.assertRaisesRegex(
                        guard.GuardError, "reserved|control|traversal",
                    ):
                        guard.run_locked_archive(
                            root / ".custom.lock", root, archive_path, digest,
                            hashlib.sha256(manifest).hexdigest(),
                        )
                    self.assertEqual([], events)
                    events.clear()
                    with mock.patch.object(
                        guard.tempfile, "mkdtemp", side_effect=recorded("mkdtemp"),
                    ), mock.patch.object(
                        guard, "ensure_deployment_root", side_effect=recorded("ensure"),
                    ), mock.patch.object(
                        guard, "safe_lock", side_effect=recorded("lock"),
                    ), mock.patch.object(
                        guard, "quiesce_for_source_update", side_effect=recorded("quiesce"),
                    ), mock.patch.object(
                        guard, "_write_sync_marker", side_effect=recorded("marker"),
                    ), mock.patch.object(
                        guard, "_apply_prepared_archive_overlay", side_effect=recorded("apply"),
                    ), self.assertRaisesRegex(
                        guard.GuardError, "reserved|control|traversal",
                    ):
                        guard.apply_archive_overlay(
                            root, archive_path, digest,
                            lock_path=root / ".custom.lock",
                        )
                    self.assertEqual([], events)

    def test_raw_archive_traversal_rejects_before_every_side_effect_boundary(self):
        guard = guard_module()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            root = base / "missing-live"
            archive_path, digest, manifest = self._minimal_overlay_archive(
                base,
                name="raw-traversal.tar.gz",
                extra_members=(("safe/../ordinary.txt", b"attacker\n"),),
            )
            events = []

            def recorded(label):
                def call(*_args, **_kwargs):
                    events.append(label)
                return call

            with mock.patch.object(
                guard.tempfile, "mkdtemp", side_effect=recorded("mkdtemp"),
            ), mock.patch.object(
                guard, "ensure_deployment_root", side_effect=recorded("ensure"),
            ), mock.patch.object(
                guard, "safe_lock", side_effect=recorded("lock"),
            ), mock.patch.object(
                guard, "quiesce_for_source_update", side_effect=recorded("quiesce"),
            ), mock.patch.object(
                guard, "_write_sync_marker", side_effect=recorded("marker"),
            ), mock.patch.object(
                guard, "_apply_prepared_archive_overlay", side_effect=recorded("apply"),
            ), self.assertRaisesRegex(guard.GuardError, "traversal|\.\."):
                guard.run_locked_archive(
                    root / ".deployment.lock", root, archive_path, digest,
                    hashlib.sha256(manifest).hexdigest(),
                )
            self.assertEqual([], events)
            self.assertFalse(root.exists())

    def test_python_overlay_api_requires_explicit_lock_authority(self):
        guard = guard_module()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            archive_path, digest, _manifest = self._minimal_overlay_archive(base)
            root = base / "html"
            root.mkdir()
            with self.assertRaises(TypeError):
                guard.apply_archive_overlay(root, archive_path, digest)
            self.assertEqual([], list(root.iterdir()))

    def test_archive_control_paths_are_rejected_before_root_quiesce_or_marker(self):
        guard = guard_module()
        reserved = (
            ".deployment.lock",
            ".deployment.lock/child",
            ".sync-code-in-progress",
            ".source.py.http-ztp-old-0123456789abcdef01234567",
            ".custom-deployment.lock",
        )
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            for index, reserved_name in enumerate(reserved):
                with self.subTest(reserved_name=reserved_name):
                    root = base / f"live-{index}"
                    archive_path = base / f"reserved-{index}.tar.gz"
                    payload = b"new\n"
                    manifest = json.dumps({
                        "schema_version": 1,
                        "files": [{
                            "path": "tools/new.py", "type": "file", "target": None,
                            "sha256": hashlib.sha256(payload).hexdigest(),
                        }],
                    }).encode("ascii")
                    self._write_archive(archive_path, [
                        ("tools/new.py", payload),
                        ("infra/docker/deployment-source-manifest.json", manifest),
                        (reserved_name, b"attacker-controlled\n"),
                    ])
                    lock_name = (
                        reserved_name if reserved_name == ".custom-deployment.lock"
                        else ".deployment.lock"
                    )
                    with mock.patch.object(
                        guard, "quiesce_for_source_update", return_value=False,
                    ) as quiesce, mock.patch.object(
                        guard, "_write_sync_marker",
                    ) as marker, self.assertRaisesRegex(
                        guard.GuardError, "reserved|control",
                    ):
                        guard.run_locked_archive(
                            root / lock_name, root, archive_path,
                            hashlib.sha256(archive_path.read_bytes()).hexdigest(),
                            hashlib.sha256(manifest).hexdigest(),
                        )
                    quiesce.assert_not_called()
                    marker.assert_not_called()
                    self.assertFalse(root.exists())

    def test_archive_never_replaces_the_live_active_project_pointer(self):
        # R-016 §7 (AP.5), O8 (owner 2026-11-07 「同意你的建议。」, relayed by http dev): the
        # server's own setup owns DAY0-Prepare/activate-project and its temporary link
        # DAY0-Prepare/.activate-project.<pid>.tmp.  An archive carrying either one (an old or
        # hand-made package) is refused before the live tree changes.
        guard = guard_module()
        pointer_link = tarfile.TarInfo("DAY0-Prepare/activate-project")
        pointer_link.type = tarfile.SYMTYPE
        pointer_link.linkname = "site-b"
        pointer_file = tarfile.TarInfo("DAY0-Prepare/activate-project")
        pointer_file.size = len(b"site-b\n")
        temporary_link = tarfile.TarInfo("DAY0-Prepare/.activate-project.4242.tmp")
        temporary_link.type = tarfile.SYMTYPE
        temporary_link.linkname = "site-b"
        cases = (
            ("pointer-link", pointer_link, b""),
            ("pointer-file", pointer_file, b"site-b\n"),
            ("temporary-link", temporary_link, b""),
        )
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            for label, member, payload in cases:
                with self.subTest(member=label):
                    root = base / f"live-{label}"
                    for project in ("site-a", "site-b"):
                        (root / "DAY0-Prepare" / project).mkdir(parents=True)
                    pointer = root / "DAY0-Prepare/activate-project"
                    pointer.symlink_to("site-a")
                    state = base / f"state-{label}"
                    state.mkdir()
                    archive_path, digest, manifest = self._minimal_overlay_archive(
                        base, name=f"{label}.tar.gz", extra_members=((member, payload),),
                    )
                    with mock.patch.object(
                        guard, "quiesce_for_source_update", return_value=False,
                    ), redirect_stdout(io.StringIO()), self.assertRaisesRegex(
                        guard.GuardError, "active project pointer",
                    ):
                        guard.run_locked_archive(
                            root / ".deployment.lock", root, archive_path, digest,
                            hashlib.sha256(manifest).hexdigest(), state_root=state,
                        )
                    self.assertEqual("site-a", os.readlink(pointer))
                    self.assertFalse(
                        os.path.lexists(root / "DAY0-Prepare/.activate-project.4242.tmp"),
                    )
                    self.assertFalse((root / "tools/example.py").exists())

    def test_overlay_rolls_back_every_member_directory_mode_and_stale_prune(self):
        guard = guard_module()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            root, archive_path, old_manifest, _new_manifest = self._transaction_fixture(base)
            before = self._tree_snapshot(root)
            original_replace = guard.os.replace

            def fail_manifest_promotion(source, destination, *args, **kwargs):
                if (
                    os.fspath(destination) == "deployment-source-manifest.json"
                    and ".deployment-source-manifest.json.http-ztp-new-"
                    in os.fspath(source)
                ):
                    raise OSError(5, "injected final-manifest promotion failure")
                return original_replace(source, destination, *args, **kwargs)

            with mock.patch.object(
                guard.os, "replace", side_effect=fail_manifest_promotion,
            ), self.assertRaisesRegex(
                guard.GuardError, "final-manifest|promote",
            ):
                guard.apply_archive_overlay(
                    root, archive_path,
                    hashlib.sha256(archive_path.read_bytes()).hexdigest(),
                    lock_path=root / ".deployment.lock",
                    trusted_old_manifest_sha256=hashlib.sha256(old_manifest).hexdigest(),
                )
            self.assertEqual(before, self._tree_snapshot(root))

    def test_overlay_rolls_back_a_parent_created_before_its_open_fails(self):
        guard = guard_module()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            root, archive_path, old_manifest, _new_manifest = self._transaction_fixture(base)
            before = self._tree_snapshot(root)
            root_identity = root.stat().st_ino
            original_open = guard.os.open
            failed = False

            def fail_created_parent_open(path, flags, *args, **kwargs):
                nonlocal failed
                directory_fd = kwargs.get("dir_fd")
                if (
                    not failed
                    and os.fspath(path) == "implicit"
                    and directory_fd is not None
                    and os.fstat(directory_fd).st_ino == root_identity
                    and (root / "implicit").is_dir()
                ):
                    failed = True
                    raise OSError(5, "injected created-parent open failure")
                return original_open(path, flags, *args, **kwargs)

            with mock.patch.object(
                guard.os, "open", side_effect=fail_created_parent_open,
            ), self.assertRaisesRegex(
                guard.GuardError, "created-parent|parent|promote",
            ):
                guard.apply_archive_overlay(
                    root, archive_path,
                    hashlib.sha256(archive_path.read_bytes()).hexdigest(),
                    lock_path=root / ".deployment.lock",
                    trusted_old_manifest_sha256=hashlib.sha256(old_manifest).hexdigest(),
                )
            self.assertTrue(failed)
            self.assertEqual(before, self._tree_snapshot(root))

    def test_overlay_rolls_back_an_explicit_directory_when_open_fails(self):
        guard = guard_module()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            root, archive_path, old_manifest, _new_manifest = self._transaction_fixture(base)
            before = self._tree_snapshot(root)
            root_identity = root.stat().st_ino
            original_open = guard.os.open
            failed = False

            def fail_created_directory_open(path, flags, *args, **kwargs):
                nonlocal failed
                directory_fd = kwargs.get("dir_fd")
                if (
                    not failed
                    and os.fspath(path) == "newdir"
                    and directory_fd is not None
                    and os.fstat(directory_fd).st_ino == root_identity
                    and (root / "newdir").is_dir()
                ):
                    failed = True
                    raise OSError(5, "injected explicit-directory open failure")
                return original_open(path, flags, *args, **kwargs)

            with mock.patch.object(
                guard.os, "open", side_effect=fail_created_directory_open,
            ), self.assertRaisesRegex(
                guard.GuardError, "explicit-directory|directory|promote",
            ):
                guard.apply_archive_overlay(
                    root, archive_path,
                    hashlib.sha256(archive_path.read_bytes()).hexdigest(),
                    lock_path=root / ".deployment.lock",
                    trusted_old_manifest_sha256=hashlib.sha256(old_manifest).hexdigest(),
                )
            self.assertTrue(failed)
            self.assertEqual(before, self._tree_snapshot(root))

    def test_overlay_rolls_back_a_parent_when_identity_stat_fails_after_mkdir(self):
        guard = guard_module()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            root, archive_path, old_manifest, _new_manifest = self._transaction_fixture(base)
            before = self._tree_snapshot(root)
            root_identity = root.stat().st_ino
            original_stat = guard.os.stat
            failed = False

            def fail_created_parent_stat(path, *args, **kwargs):
                nonlocal failed
                directory_fd = kwargs.get("dir_fd")
                if (
                    not failed
                    and os.fspath(path) == "implicit"
                    and directory_fd is not None
                    and os.fstat(directory_fd).st_ino == root_identity
                ):
                    current = original_stat(path, *args, **kwargs)
                    if stat.S_ISDIR(current.st_mode):
                        failed = True
                        raise OSError(5, "injected created-parent identity stat failure")
                return original_stat(path, *args, **kwargs)

            with mock.patch.object(
                guard.os, "stat", side_effect=fail_created_parent_stat,
            ), self.assertRaisesRegex(
                guard.GuardError, "identity stat|parent|promote",
            ):
                guard.apply_archive_overlay(
                    root, archive_path,
                    hashlib.sha256(archive_path.read_bytes()).hexdigest(),
                    lock_path=root / ".deployment.lock",
                    trusted_old_manifest_sha256=hashlib.sha256(old_manifest).hexdigest(),
                )
            self.assertTrue(failed)
            self.assertEqual(before, self._tree_snapshot(root))

    def test_overlay_rolls_back_an_explicit_directory_when_identity_stat_fails(self):
        guard = guard_module()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            root, archive_path, old_manifest, _new_manifest = self._transaction_fixture(base)
            before = self._tree_snapshot(root)
            root_identity = root.stat().st_ino
            original_stat = guard.os.stat
            failed = False

            def fail_created_directory_stat(path, *args, **kwargs):
                nonlocal failed
                directory_fd = kwargs.get("dir_fd")
                if (
                    not failed
                    and os.fspath(path) == "newdir"
                    and directory_fd is not None
                    and os.fstat(directory_fd).st_ino == root_identity
                ):
                    current = original_stat(path, *args, **kwargs)
                    if stat.S_ISDIR(current.st_mode):
                        failed = True
                        raise OSError(5, "injected explicit-directory identity stat failure")
                return original_stat(path, *args, **kwargs)

            with mock.patch.object(
                guard.os, "stat", side_effect=fail_created_directory_stat,
            ), self.assertRaisesRegex(
                guard.GuardError, "identity stat|directory|promote",
            ):
                guard.apply_archive_overlay(
                    root, archive_path,
                    hashlib.sha256(archive_path.read_bytes()).hexdigest(),
                    lock_path=root / ".deployment.lock",
                    trusted_old_manifest_sha256=hashlib.sha256(old_manifest).hexdigest(),
                )
            self.assertTrue(failed)
            self.assertEqual(before, self._tree_snapshot(root))

    def test_overlay_directory_name_swap_reports_incomplete_rollback(self):
        guard = guard_module()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            root, archive_path, old_manifest, _new_manifest = self._transaction_fixture(base)
            tools = root / "tools"
            displaced = base / "tools.displaced"
            outside = base / "outside"
            outside.mkdir()
            (outside / "sentinel").write_bytes(b"outside\n")
            original_promote = guard._promote_staged_member
            swapped = False

            def swap_existing_directory_after_mode_change(*args, **kwargs):
                nonlocal swapped
                result = original_promote(*args, **kwargs)
                item = args[6]
                if not swapped and item[1] == ("tools",) and item[2] == "dir":
                    tools.rename(displaced)
                    tools.symlink_to(outside, target_is_directory=True)
                    swapped = True
                return result

            try:
                with mock.patch.object(
                    guard, "_promote_staged_member",
                    side_effect=swap_existing_directory_after_mode_change,
                ), self.assertRaisesRegex(
                    guard.GuardError, "roll back|rollback|directory.*changed",
                ):
                    guard.apply_archive_overlay(
                        root, archive_path,
                        hashlib.sha256(archive_path.read_bytes()).hexdigest(),
                        lock_path=root / ".deployment.lock",
                        trusted_old_manifest_sha256=hashlib.sha256(old_manifest).hexdigest(),
                    )
                self.assertTrue(swapped)
                self.assertEqual(b"outside\n", (outside / "sentinel").read_bytes())
            finally:
                if tools.is_symlink():
                    tools.unlink()
                if displaced.exists():
                    displaced.rename(tools)

    def test_overlay_parent_fsync_failure_restores_old_file_instead_of_losing_both(self):
        guard = guard_module()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            root, archive_path, old_manifest, _new_manifest = self._transaction_fixture(base)
            before = self._tree_snapshot(root)
            tools_identity = (root / "tools").stat().st_ino
            original_fsync = guard.os.fsync
            failed = False

            def fail_first_tools_directory_fsync(descriptor):
                nonlocal failed
                metadata = os.fstat(descriptor)
                if (
                    not failed
                    and stat.S_ISDIR(metadata.st_mode)
                    and metadata.st_ino == tools_identity
                ):
                    failed = True
                    raise OSError(5, "injected promotion directory fsync failure")
                return original_fsync(descriptor)

            with mock.patch.object(
                guard.os, "fsync", side_effect=fail_first_tools_directory_fsync,
            ), self.assertRaisesRegex(
                guard.GuardError, "fsync|promote|publication",
            ):
                guard.apply_archive_overlay(
                    root, archive_path,
                    hashlib.sha256(archive_path.read_bytes()).hexdigest(),
                    lock_path=root / ".deployment.lock",
                    trusted_old_manifest_sha256=hashlib.sha256(old_manifest).hexdigest(),
                )
            self.assertTrue(failed)
            self.assertEqual(before, self._tree_snapshot(root))

    def test_committed_overlay_cleanup_fsync_failure_keeps_complete_new_tree(self):
        guard = guard_module()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            root = base / "html"
            tools = root / "tools"
            tools.mkdir(parents=True)
            target = tools / "only.py"
            target.write_bytes(b"old\n")
            old_record = {
                "path": "tools/only.py", "type": "file", "target": None,
                "sha256": hashlib.sha256(b"old\n").hexdigest(),
            }
            manifest_path = root / "infra/docker/deployment-source-manifest.json"
            manifest_path.parent.mkdir(parents=True)
            old_manifest = (
                json.dumps({"schema_version": 1, "files": [old_record]}, sort_keys=True)
                + "\n"
            ).encode("ascii")
            manifest_path.write_bytes(old_manifest)
            new_record = {
                "path": "tools/only.py", "type": "file", "target": None,
                "sha256": hashlib.sha256(b"new\n").hexdigest(),
            }
            new_manifest = (
                json.dumps({"schema_version": 1, "files": [new_record]}, sort_keys=True)
                + "\n"
            ).encode("ascii")
            archive_path = base / "payload.tar.gz"
            self._write_archive(archive_path, [
                ("tools/only.py", b"new\n"),
                ("infra/docker/deployment-source-manifest.json", new_manifest),
            ])
            tools_identity = (root / "tools").stat().st_ino
            original_fsync = guard.os.fsync
            tools_syncs = 0

            def fail_tools_cleanup_fsync(descriptor):
                nonlocal tools_syncs
                metadata = os.fstat(descriptor)
                if stat.S_ISDIR(metadata.st_mode) and metadata.st_ino == tools_identity:
                    tools_syncs += 1
                    if tools_syncs == 2:
                        raise OSError(5, "injected committed cleanup fsync failure")
                return original_fsync(descriptor)

            with mock.patch.object(
                guard.os, "fsync", side_effect=fail_tools_cleanup_fsync,
            ), self.assertRaisesRegex(
                guard.GuardError, "committed.*cleanup|cleanup.*committed",
            ):
                guard.apply_archive_overlay(
                    root, archive_path,
                    hashlib.sha256(archive_path.read_bytes()).hexdigest(),
                    lock_path=root / ".deployment.lock",
                    trusted_old_manifest_sha256=hashlib.sha256(old_manifest).hexdigest(),
                )
            self.assertEqual(b"new\n", target.read_bytes())
            self.assertEqual(
                new_manifest, manifest_path.read_bytes(),
            )

    def test_finalize_parent_swap_after_verification_never_unlinks_outside_root(self):
        guard = guard_module()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            root = base / "html"
            tools = root / "tools"
            tools.mkdir(parents=True)
            displaced = base / "tools.displaced"
            outside = base / "outside"
            outside.mkdir()
            old_payload = b"receipt-bound-old\n"
            (tools / "old.py").write_bytes(old_payload)
            (outside / "old.py").write_bytes(old_payload)
            new_payload = b"new\n"
            (tools / "new.py").write_bytes(new_payload)
            manifest = root / "infra/docker/deployment-source-manifest.json"
            manifest.parent.mkdir(parents=True)
            manifest.write_text(json.dumps({
                "schema_version": 1,
                "files": [{
                    "path": "tools/new.py", "type": "file", "target": None,
                    "sha256": hashlib.sha256(new_payload).hexdigest(),
                }],
            }) + "\n", encoding="ascii")
            old_records = {
                "tools/old.py": {
                    "path": "tools/old.py", "type": "file", "target": None,
                    "sha256": hashlib.sha256(old_payload).hexdigest(),
                },
            }
            swapped = False

            def swap_parent_after_verification():
                nonlocal swapped
                if not swapped:
                    tools.rename(displaced)
                    tools.symlink_to(outside, target_is_directory=True)
                    swapped = True

            try:
                with mock.patch.object(
                    guard, "_TEST_AFTER_STALE_VERIFY",
                    side_effect=swap_parent_after_verification,
                ), self.assertRaisesRegex(
                    guard.GuardError, "parent|directory|identity|symlink",
                ):
                    guard._finalize_live_source_update(
                        root, base / "state", old_records, docker_managed=False,
                    )
                self.assertTrue(swapped)
                self.assertEqual(old_payload, (outside / "old.py").read_bytes())
                self.assertEqual(old_payload, (displaced / "old.py").read_bytes())
            finally:
                if tools.is_symlink():
                    tools.unlink()
                if displaced.exists():
                    displaced.rename(tools)

    def test_finalize_manifest_swap_rolls_back_stale_prune_before_receipt(self):
        guard = guard_module()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            root = base / "html"
            tools = root / "tools"
            tools.mkdir(parents=True)
            old_payload = b"old\n"
            new_payload = b"new\n"
            old = tools / "old.py"
            new = tools / "new.py"
            old.write_bytes(old_payload)
            new.write_bytes(new_payload)
            manifest = root / "infra/docker/deployment-source-manifest.json"
            manifest.parent.mkdir(parents=True)
            manifest.write_text(json.dumps({
                "schema_version": 1,
                "files": [{
                    "path": "tools/new.py", "type": "file", "target": None,
                    "sha256": hashlib.sha256(new_payload).hexdigest(),
                }],
            }) + "\n", encoding="ascii")
            displaced_manifest = base / "verified-manifest"
            old_records = {
                "tools/old.py": {
                    "path": "tools/old.py", "type": "file", "target": None,
                    "sha256": hashlib.sha256(old_payload).hexdigest(),
                },
            }
            original_verify = guard._verify_manifest_tree_held
            swapped = False

            def swap_manifest_after_tree_verification(*args, **kwargs):
                nonlocal swapped
                result = original_verify(*args, **kwargs)
                manifest.rename(displaced_manifest)
                manifest.write_bytes(b"attacker replacement\n")
                swapped = True
                return result

            with mock.patch.object(
                guard, "_verify_manifest_tree_held",
                side_effect=swap_manifest_after_tree_verification,
            ), mock.patch.object(
                guard, "write_deployment_owner",
            ) as receipt, self.assertRaisesRegex(
                guard.GuardError, "manifest authority",
            ):
                guard._finalize_live_source_update(
                    root, base / "state", old_records, docker_managed=True,
                    _ownership_target=(os.getuid(), os.getgid()),
                )
            self.assertTrue(swapped)
            self.assertEqual(old_payload, old.read_bytes())
            receipt.assert_not_called()

    def test_finalize_rejects_a_manifest_parent_detached_from_held_root(self):
        guard = guard_module()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            root = base / "html"
            tools = root / "tools"
            tools.mkdir(parents=True)
            old_payload = b"old\n"
            new_payload = b"new\n"
            old = tools / "old.py"
            new = tools / "new.py"
            old.write_bytes(old_payload)
            new.write_bytes(new_payload)
            manifest = root / "infra/docker/deployment-source-manifest.json"
            manifest.parent.mkdir(parents=True)
            manifest.write_text(json.dumps({
                "schema_version": 1,
                "files": [{
                    "path": "tools/new.py", "type": "file", "target": None,
                    "sha256": hashlib.sha256(new_payload).hexdigest(),
                }],
            }) + "\n", encoding="ascii")
            old_records = {
                "tools/old.py": {
                    "path": "tools/old.py", "type": "file", "target": None,
                    "sha256": hashlib.sha256(old_payload).hexdigest(),
                },
            }
            detached = base / "docker.detached"
            swapped = False

            def detach_manifest_parent():
                nonlocal swapped
                if not swapped:
                    manifest.parent.rename(detached)
                    manifest.parent.mkdir()
                    manifest.write_text(
                        json.dumps({"schema_version": 1, "files": []}) + "\n",
                        encoding="ascii",
                    )
                    swapped = True

            with mock.patch.object(
                guard, "_TEST_AFTER_STALE_VERIFY",
                side_effect=detach_manifest_parent,
            ), mock.patch.object(
                guard, "write_deployment_owner",
            ) as receipt, self.assertRaisesRegex(
                guard.GuardError, "manifest.*parent|parent.*identity|directory.*changed",
            ):
                guard._finalize_live_source_update(
                    root, base / "state", old_records, docker_managed=True,
                    _ownership_target=(os.getuid(), os.getgid()),
                )
            self.assertTrue(swapped)
            self.assertEqual(old_payload, old.read_bytes())
            receipt.assert_not_called()

    def test_finalize_restores_a_stale_replacement_moved_by_late_rename_race(self):
        guard = guard_module()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            root = base / "html"
            tools = root / "tools"
            tools.mkdir(parents=True)
            old_payload = b"receipt-bound-old\n"
            replacement_payload = b"concurrent-replacement\n"
            old = tools / "old.py"
            new = tools / "new.py"
            old.write_bytes(old_payload)
            new.write_bytes(b"new\n")
            manifest = root / "infra/docker/deployment-source-manifest.json"
            manifest.parent.mkdir(parents=True)
            manifest.write_text(json.dumps({
                "schema_version": 1,
                "files": [{
                    "path": "tools/new.py", "type": "file", "target": None,
                    "sha256": hashlib.sha256(b"new\n").hexdigest(),
                }],
            }) + "\n", encoding="ascii")
            old_records = {
                "tools/old.py": {
                    "path": "tools/old.py", "type": "file", "target": None,
                    "sha256": hashlib.sha256(old_payload).hexdigest(),
                },
            }
            original_replace = guard.os.replace
            raced = False

            def replace_stale_after_identity_check(source, destination, *args, **kwargs):
                nonlocal raced
                if (
                    not raced
                    and os.fspath(source) == "old.py"
                    and ".old.py.http-ztp-stale-" in os.fspath(destination)
                ):
                    old.unlink()
                    old.write_bytes(replacement_payload)
                    raced = True
                return original_replace(source, destination, *args, **kwargs)

            with mock.patch.object(
                guard.os, "replace", side_effect=replace_stale_after_identity_check,
            ), mock.patch.object(
                guard, "write_deployment_owner",
            ) as receipt, self.assertRaisesRegex(
                guard.GuardError, "stale.*changed|rollback|roll back|identity",
            ):
                guard._finalize_live_source_update(
                    root, base / "state", old_records, docker_managed=True,
                    _ownership_target=(os.getuid(), os.getgid()),
                )
            self.assertTrue(raced)
            self.assertEqual(replacement_payload, old.read_bytes())
            self.assertFalse(any(
                ".old.py.http-ztp-stale-" in path.name
                for path in tools.iterdir()
            ))
            receipt.assert_not_called()

    def test_finalize_rejects_in_place_manifest_mutation_before_receipt(self):
        guard = guard_module()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            root = base / "html"
            tools = root / "tools"
            tools.mkdir(parents=True)
            old_payload = b"old\n"
            new_payload = b"new\n"
            old = tools / "old.py"
            new = tools / "new.py"
            old.write_bytes(old_payload)
            new.write_bytes(new_payload)
            manifest = root / "infra/docker/deployment-source-manifest.json"
            manifest.parent.mkdir(parents=True)
            manifest.write_text(json.dumps({
                "schema_version": 1,
                "files": [{
                    "path": "tools/new.py", "type": "file", "target": None,
                    "sha256": hashlib.sha256(new_payload).hexdigest(),
                }],
            }) + "\n", encoding="ascii")
            old_records = {
                "tools/old.py": {
                    "path": "tools/old.py", "type": "file", "target": None,
                    "sha256": hashlib.sha256(old_payload).hexdigest(),
                },
            }
            mutated = False

            def mutate_manifest_in_place():
                nonlocal mutated
                if not mutated:
                    with manifest.open("r+b") as stream:
                        stream.seek(0)
                        stream.write(b"{\"attacker\":true}\n")
                        stream.truncate()
                    mutated = True

            with mock.patch.object(
                guard, "_TEST_AFTER_STALE_VERIFY",
                side_effect=mutate_manifest_in_place,
            ), mock.patch.object(
                guard, "write_deployment_owner",
            ) as receipt, self.assertRaisesRegex(
                guard.GuardError, "manifest authority|manifest.*changed",
            ):
                guard._finalize_live_source_update(
                    root, base / "state", old_records, docker_managed=True,
                    _ownership_target=(os.getuid(), os.getgid()),
                )
            self.assertTrue(mutated)
            self.assertEqual(old_payload, old.read_bytes())
            receipt.assert_not_called()

    def test_finalize_reverifies_manifest_content_after_stale_prune(self):
        guard = guard_module()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            root = base / "html"
            tools = root / "tools"
            tools.mkdir(parents=True)
            old_payload = b"old\n"
            new_payload = b"new\n"
            old = tools / "old.py"
            new = tools / "new.py"
            old.write_bytes(old_payload)
            new.write_bytes(new_payload)
            manifest = root / "infra/docker/deployment-source-manifest.json"
            manifest.parent.mkdir(parents=True)
            manifest.write_text(json.dumps({
                "schema_version": 1,
                "files": [{
                    "path": "tools/new.py", "type": "file", "target": None,
                    "sha256": hashlib.sha256(new_payload).hexdigest(),
                }],
            }) + "\n", encoding="ascii")
            old_records = {
                "tools/old.py": {
                    "path": "tools/old.py", "type": "file", "target": None,
                    "sha256": hashlib.sha256(old_payload).hexdigest(),
                },
            }
            mutated = False

            def mutate_verified_new_content():
                nonlocal mutated
                if not mutated:
                    new.write_bytes(b"MUTATED\n")
                    mutated = True

            with mock.patch.object(
                guard, "_TEST_AFTER_STALE_VERIFY",
                side_effect=mutate_verified_new_content,
            ), mock.patch.object(
                guard, "write_deployment_owner",
            ) as receipt, self.assertRaisesRegex(
                guard.GuardError, "manifest member hash|changed",
            ):
                guard._finalize_live_source_update(
                    root, base / "state", old_records, docker_managed=True,
                    _ownership_target=(os.getuid(), os.getgid()),
                )
            self.assertTrue(mutated)
            self.assertEqual(old_payload, old.read_bytes())
            receipt.assert_not_called()

    def test_finalize_reverifies_manifest_content_after_transaction_commit(self):
        guard = guard_module()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            root = base / "html"
            tools = root / "tools"
            tools.mkdir(parents=True)
            old_payload = b"old\n"
            new_payload = b"new\n"
            old = tools / "old.py"
            new = tools / "new.py"
            old.write_bytes(old_payload)
            new.write_bytes(new_payload)
            manifest = root / "infra/docker/deployment-source-manifest.json"
            manifest.parent.mkdir(parents=True)
            manifest.write_text(json.dumps({
                "schema_version": 1,
                "files": [{
                    "path": "tools/new.py", "type": "file", "target": None,
                    "sha256": hashlib.sha256(new_payload).hexdigest(),
                }],
            }) + "\n", encoding="ascii")
            old_records = {
                "tools/old.py": {
                    "path": "tools/old.py", "type": "file", "target": None,
                    "sha256": hashlib.sha256(old_payload).hexdigest(),
                },
            }
            original_commit = guard._OverlayTransaction.commit
            mutated = False

            def commit_then_mutate(transaction):
                nonlocal mutated
                result = original_commit(transaction)
                new.write_bytes(b"MUTATED\n")
                mutated = True
                return result

            with mock.patch.object(
                guard._OverlayTransaction, "commit", commit_then_mutate,
            ), mock.patch.object(
                guard, "write_deployment_owner",
            ) as receipt, self.assertRaisesRegex(
                guard.GuardError, "manifest member hash|changed",
            ):
                guard._finalize_live_source_update(
                    root, base / "state", old_records, docker_managed=True,
                    _ownership_target=(os.getuid(), os.getgid()),
                )
            self.assertTrue(mutated)
            receipt.assert_not_called()

    def test_safe_overlay_rejects_live_parent_symlink_before_any_write(self):
        guard = guard_module()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            root = base / "html"
            outside = base / "outside"
            root.mkdir()
            outside.mkdir()
            (outside / "sentinel").write_text("unchanged\n", encoding="utf-8")
            (root / "tools").symlink_to(outside)
            archive_path = base / "payload.tar.gz"
            self._write_archive(archive_path, [
                ("tools/new.py", b"print('new')\n"),
                ("infra/docker/deployment-source-manifest.json", json.dumps({
                    "schema_version": 1,
                    "files": [{
                        "path": "tools/new.py", "type": "file", "target": None,
                        "sha256": hashlib.sha256(b"print('new')\n").hexdigest(),
                    }],
                }).encode("ascii")),
            ])
            digest = hashlib.sha256(archive_path.read_bytes()).hexdigest()
            with self.assertRaisesRegex(guard.GuardError, "ancestor.*symlink|directory"):
                guard.apply_archive_overlay(
                    root, archive_path, digest,
                    lock_path=root / ".deployment.lock",
                )
            self.assertEqual(
                "unchanged\n", (outside / "sentinel").read_text(encoding="utf-8"),
            )
            self.assertFalse((outside / "new.py").exists())

    def test_safe_overlay_root_swap_at_publish_is_contained_and_rolled_back(self):
        guard = guard_module()
        payload = b"verified-source\n"
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            archive_path = base / "payload.tar.gz"
            self._write_archive(archive_path, [
                ("tools/example.py", payload),
                ("infra/docker/deployment-source-manifest.json", json.dumps({
                    "schema_version": 1,
                    "files": [{
                        "path": "tools/example.py", "type": "file", "target": None,
                        "sha256": hashlib.sha256(payload).hexdigest(),
                    }],
                }).encode("ascii")),
            ])
            digest = hashlib.sha256(archive_path.read_bytes()).hexdigest()
            root = base / "html"
            root.mkdir()
            displaced = base / "html.displaced"
            attacker = base / "attacker"
            (attacker / "tools").mkdir(parents=True)
            (attacker / "infra" / "docker").mkdir(parents=True)
            real_mkstemp = guard.tempfile.mkstemp
            real_replace = guard.os.replace
            swapped = False

            def swap_root_once():
                nonlocal swapped
                if not swapped:
                    root.rename(displaced)
                    root.symlink_to(attacker, target_is_directory=True)
                    swapped = True

            def swap_root_then_mkstemp(*args, **kwargs):
                swap_root_once()
                return real_mkstemp(*args, **kwargs)

            def swap_root_then_replace(*args, **kwargs):
                swap_root_once()
                return real_replace(*args, **kwargs)

            try:
                with mock.patch.object(
                    guard.tempfile, "mkstemp", side_effect=swap_root_then_mkstemp,
                ), mock.patch.object(
                    guard.os, "replace", side_effect=swap_root_then_replace,
                ):
                    with self.assertRaisesRegex(
                        guard.GuardError, "root.*(changed|identity)",
                    ):
                        guard.apply_archive_overlay(
                            root, archive_path, digest,
                            lock_path=root / ".deployment.lock",
                        )
            finally:
                if root.is_symlink():
                    root.unlink()
                if displaced.exists():
                    displaced.rename(root)

            self.assertTrue(swapped)
            self.assertEqual(
                [],
                [
                    path.relative_to(attacker).as_posix()
                    for path in attacker.rglob("*")
                    if path.is_file() or path.is_symlink()
                ],
            )
            self.assertFalse((root / "tools" / "example.py").exists())
            self.assertFalse(
                (root / "infra" / "docker" / "deployment-source-manifest.json").exists()
            )

    def test_safe_overlay_rejects_expanded_capacity_before_live_write(self):
        guard = guard_module()
        payload = b"verified-source\n"
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            archive_path = base / "payload.tar.gz"
            self._write_archive(archive_path, [
                ("tools/example.py", payload),
                ("DAY0-Prepare/customer/highly-compressible.bin", b"0" * (2 * 1024 * 1024)),
                ("infra/docker/deployment-source-manifest.json", json.dumps({
                    "schema_version": 1,
                    "files": [{
                        "path": "tools/example.py", "type": "file", "target": None,
                        "sha256": hashlib.sha256(payload).hexdigest(),
                    }],
                }).encode("ascii")),
            ])
            digest = hashlib.sha256(archive_path.read_bytes()).hexdigest()
            root = base / "html"
            root.mkdir()
            staging_parent = base / "staging"
            staging_parent.mkdir()
            available = 65 * 1024 * 1024
            filesystem = SimpleNamespace(
                f_bavail=available, f_frsize=1,
                f_files=1_000_000, f_favail=1_000_000,
            )
            real_mkdtemp = tempfile.mkdtemp

            def private_stage(*, prefix):
                return real_mkdtemp(prefix=prefix, dir=staging_parent)

            with mock.patch.object(
                guard.tempfile, "mkdtemp", side_effect=private_stage,
            ), mock.patch.object(
                guard.os, "fstatvfs", return_value=filesystem,
            ), self.assertRaisesRegex(
                guard.GuardError, "expanded.*(space|capacity)",
            ):
                guard.apply_archive_overlay(
                    root, archive_path, digest,
                    lock_path=root / ".deployment.lock",
                )

            self.assertEqual([], list(root.iterdir()))
            self.assertEqual([], list(staging_parent.iterdir()))

    def test_safe_overlay_rejects_duplicate_hardlink_and_special_members(self):
        guard = guard_module()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            cases = {}
            duplicate = base / "duplicate.tar.gz"
            self._write_archive(duplicate, [("same", b"a"), ("./same", b"b")])
            cases["duplicate"] = duplicate
            hardlink = base / "hardlink.tar.gz"
            hard = tarfile.TarInfo("hard")
            hard.type = tarfile.LNKTYPE
            hard.linkname = "target"
            self._write_archive(hardlink, [(hard, b"")])
            cases["hardlink"] = hardlink
            special = base / "special.tar.gz"
            fifo = tarfile.TarInfo("fifo")
            fifo.type = tarfile.FIFOTYPE
            self._write_archive(special, [(fifo, b"")])
            cases["special"] = special
            for label, path in cases.items():
                with self.subTest(label=label), self.assertRaises(guard.GuardError):
                    guard.apply_archive_overlay(
                        base / "html", path,
                        hashlib.sha256(path.read_bytes()).hexdigest(),
                        lock_path=base / "html" / ".deployment.lock",
                    )

    def test_safe_overlay_prunes_only_hash_bound_previous_source(self):
        guard = guard_module()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            root = base / "html"
            old = root / "ztp/removed-source.py"
            old.parent.mkdir(parents=True)
            old.write_bytes(b"old source\n")
            manifest_path = root / "infra/docker/deployment-source-manifest.json"
            manifest_path.parent.mkdir(parents=True)
            manifest_path.write_text(json.dumps({
                "schema_version": 1,
                "files": [{
                    "path": "ztp/removed-source.py", "type": "file", "target": None,
                    "sha256": hashlib.sha256(old.read_bytes()).hexdigest(),
                }],
            }) + "\n", encoding="ascii")
            new_payload = b"new source\n"
            new_manifest = json.dumps({
                "schema_version": 1,
                "files": [{
                    "path": "ztp/new-source.py", "type": "file", "target": None,
                    "sha256": hashlib.sha256(new_payload).hexdigest(),
                }],
            }).encode("ascii")
            archive_path = base / "payload.tar.gz"
            self._write_archive(archive_path, [
                ("ztp/new-source.py", new_payload),
                ("infra/docker/deployment-source-manifest.json", new_manifest),
            ])
            old_manifest_sha256 = hashlib.sha256(
                manifest_path.read_bytes()
            ).hexdigest()
            guard.apply_archive_overlay(
                root, archive_path,
                hashlib.sha256(archive_path.read_bytes()).hexdigest(),
                lock_path=root / ".deployment.lock",
                trusted_old_manifest_sha256=old_manifest_sha256,
            )
            self.assertFalse(old.exists())
            self.assertEqual(new_payload, (root / "ztp/new-source.py").read_bytes())

    def test_safe_overlay_never_trusts_unbound_old_manifest_for_pruning(self):
        guard = guard_module()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            root = base / "html"
            protected = root / "DAY0-Prepare/customer/01-global.yaml"
            protected.parent.mkdir(parents=True)
            protected.write_bytes(b"project authority\n")
            old_manifest = root / "infra/docker/deployment-source-manifest.json"
            old_manifest.parent.mkdir(parents=True)
            old_manifest.write_text(json.dumps({
                "schema_version": 1,
                "files": [{
                    "path": "DAY0-Prepare/customer/01-global.yaml",
                    "type": "file", "target": None,
                    "sha256": hashlib.sha256(protected.read_bytes()).hexdigest(),
                }],
            }) + "\n", encoding="ascii")
            new_payload = b"new\n"
            archive_path = base / "payload.tar.gz"
            self._write_archive(archive_path, [
                ("tools/new.py", new_payload),
                ("infra/docker/deployment-source-manifest.json", json.dumps({
                    "schema_version": 1, "files": [{
                        "path": "tools/new.py", "type": "file", "target": None,
                        "sha256": hashlib.sha256(new_payload).hexdigest(),
                    }],
                }).encode("ascii")),
            ])
            guard.apply_archive_overlay(
                root, archive_path,
                hashlib.sha256(archive_path.read_bytes()).hexdigest(),
                lock_path=root / ".deployment.lock",
            )
            self.assertEqual(b"project authority\n", protected.read_bytes())

    def test_safe_overlay_rejects_old_manifest_digest_mismatch_before_pruning(self):
        guard = guard_module()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            root = base / "html"
            stale = root / "tools/removed.py"
            stale.parent.mkdir(parents=True)
            stale.write_bytes(b"old\n")
            old_manifest = root / "infra/docker/deployment-source-manifest.json"
            old_manifest.parent.mkdir(parents=True)
            old_manifest.write_text(json.dumps({
                "schema_version": 1,
                "files": [{
                    "path": "tools/removed.py", "type": "file", "target": None,
                    "sha256": hashlib.sha256(stale.read_bytes()).hexdigest(),
                }],
            }) + "\n", encoding="ascii")
            new_payload = b"new\n"
            archive_path = base / "payload.tar.gz"
            self._write_archive(archive_path, [
                ("tools/new.py", new_payload),
                ("infra/docker/deployment-source-manifest.json", json.dumps({
                    "schema_version": 1, "files": [{
                        "path": "tools/new.py", "type": "file", "target": None,
                        "sha256": hashlib.sha256(new_payload).hexdigest(),
                    }],
                }).encode("ascii")),
            ])
            with self.assertRaisesRegex(guard.GuardError, "old source manifest.*digest"):
                guard.apply_archive_overlay(
                    root, archive_path,
                    hashlib.sha256(archive_path.read_bytes()).hexdigest(),
                    lock_path=root / ".deployment.lock",
                    trusted_old_manifest_sha256="0" * 64,
                )
            self.assertEqual(b"old\n", stale.read_bytes())

    def test_safe_overlay_retries_partial_os_write_until_member_is_complete(self):
        guard = guard_module()
        payload = b"x" * 8192
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            root = base / "html"
            root.mkdir()
            archive_path = base / "payload.tar.gz"
            self._write_archive(archive_path, [
                ("tools/x.py", payload),
                ("infra/docker/deployment-source-manifest.json", json.dumps({
                    "schema_version": 1,
                    "files": [{
                        "path": "tools/x.py", "type": "file", "target": None,
                        "sha256": hashlib.sha256(payload).hexdigest(),
                    }],
                }).encode("ascii")),
            ])
            original_write = guard.os.write

            def partial_write(descriptor, value):
                return original_write(descriptor, value[: max(1, len(value) // 2)])

            with mock.patch.object(guard.os, "write", side_effect=partial_write):
                guard.apply_archive_overlay(
                    root, archive_path,
                    hashlib.sha256(archive_path.read_bytes()).hexdigest(),
                    lock_path=root / ".deployment.lock",
                )
            self.assertEqual(payload, (root / "tools/x.py").read_bytes())

    def test_safe_overlay_rejects_symlink_chain_that_resolves_outside_root(self):
        guard = guard_module()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            root = base / "html"
            outside = base / "outside"
            root.mkdir()
            outside.mkdir()
            (outside / "secret").write_text("outside\n", encoding="utf-8")
            (root / "escape").symlink_to(outside)
            symlink = tarfile.TarInfo("safe/link")
            symlink.type = tarfile.SYMTYPE
            symlink.linkname = "../escape/secret"
            new_payload = b"new\n"
            archive_path = base / "payload.tar.gz"
            self._write_archive(archive_path, [
                (symlink, b""),
                ("tools/new.py", new_payload),
                ("infra/docker/deployment-source-manifest.json", json.dumps({
                    "schema_version": 1, "files": [{
                        "path": "tools/new.py", "type": "file", "target": None,
                        "sha256": hashlib.sha256(new_payload).hexdigest(),
                    }],
                }).encode("ascii")),
            ])
            with self.assertRaisesRegex(guard.GuardError, "symlink.*root|escape"):
                guard.apply_archive_overlay(
                    root, archive_path,
                    hashlib.sha256(archive_path.read_bytes()).hexdigest(),
                    lock_path=root / ".deployment.lock",
                )
            self.assertFalse((root / "safe").exists())

    def test_archive_parse_failure_precedes_container_quiesce_and_marker(self):
        guard = guard_module()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            root.mkdir(exist_ok=True)
            state = root / "state"
            state.mkdir()
            archive_path = root / "payload.tar.gz"
            archive_path.write_bytes(b"not a tar")
            with mock.patch.object(
                guard, "safe_lock", side_effect=lambda *_args, **_kwargs: contextmanager(
                    lambda: (yield 9)
                )(),
            ) as lock, mock.patch.object(
                guard, "quiesce_for_source_update", return_value=True,
            ) as quiesce, redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                with self.assertRaises(guard.GuardError):
                    guard.run_locked_archive(
                        root / ".deployment.lock", root, archive_path,
                        hashlib.sha256(archive_path.read_bytes()).hexdigest(),
                        "a" * 64,
                        runtime="docker", state_root=state,
                    )
            lock.assert_not_called()
            quiesce.assert_not_called()
            self.assertFalse((root / ".sync-code-in-progress").exists())

    def test_archive_runtime_binds_trusted_receipt_and_prunes_on_next_upgrade(self):
        guard = guard_module()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            root = base / "html"
            state = base / "state"
            root.mkdir()
            state.mkdir()

            def package(path, member_name, payload):
                manifest = json.dumps({
                    "schema_version": 1,
                    "files": [{
                        "path": member_name, "type": "file", "target": None,
                        "sha256": hashlib.sha256(payload).hexdigest(),
                    }],
                }).encode("ascii")
                self._write_archive(path, [
                    (member_name, payload),
                    ("infra/docker/deployment-source-manifest.json", manifest),
                ])
                return hashlib.sha256(manifest).hexdigest()

            first = base / "first.tar.gz"
            first_manifest = package(first, "tools/old.py", b"old\n")
            with mock.patch.object(
                guard, "quiesce_for_source_update", return_value=True,
            ), redirect_stdout(io.StringIO()):
                guard.run_locked_archive(
                    root / ".deployment.lock", root, first,
                    hashlib.sha256(first.read_bytes()).hexdigest(),
                    first_manifest,
                    runtime="docker", state_root=state,
                    _ownership_target=(os.getuid(), os.getgid()),
                )
            owner = json.loads(
                (state / "deployment-owner.json").read_text(encoding="utf-8")
            )
            self.assertRegex(owner["source_manifest_sha256"], r"^[0-9a-f]{64}$")

            second = base / "second.tar.gz"
            second_manifest = package(second, "tools/new.py", b"new\n")
            with mock.patch.object(
                guard, "quiesce_for_source_update", return_value=True,
            ), redirect_stdout(io.StringIO()):
                guard.run_locked_archive(
                    root / ".deployment.lock", root, second,
                    hashlib.sha256(second.read_bytes()).hexdigest(),
                    second_manifest,
                    runtime="docker", state_root=state,
                    _ownership_target=(os.getuid(), os.getgid()),
                )
            self.assertFalse((root / "tools/old.py").exists())
            self.assertEqual(b"new\n", (root / "tools/new.py").read_bytes())

    def test_archive_owner_promotion_failure_retries_from_pending_authority(self):
        guard = guard_module()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            root = base / "html"
            state = base / "state"
            old = root / "tools/old.py"
            old.parent.mkdir(parents=True)
            state.mkdir()
            old.write_bytes(b"old\n")
            manifest = root / "infra/docker/deployment-source-manifest.json"
            manifest.parent.mkdir(parents=True)
            old_manifest_payload = (json.dumps({
                "schema_version": 1,
                "files": [{
                    "path": "tools/old.py", "type": "file", "target": None,
                    "sha256": hashlib.sha256(old.read_bytes()).hexdigest(),
                }],
            }) + "\n").encode("ascii")
            manifest.write_bytes(old_manifest_payload)
            old_digest = hashlib.sha256(old_manifest_payload).hexdigest()
            guard.write_deployment_owner(
                state / "deployment-owner.json", root,
                source_manifest_sha256=old_digest,
            )

            new_payload = b"new\n"
            new_manifest_payload = (json.dumps({
                "schema_version": 1,
                "files": [{
                    "path": "tools/new.py", "type": "file", "target": None,
                    "sha256": hashlib.sha256(new_payload).hexdigest(),
                }],
            }) + "\n").encode("ascii")
            new_digest = hashlib.sha256(new_manifest_payload).hexdigest()
            archive = base / "new.tar.gz"
            self._write_archive(archive, [
                ("tools/new.py", new_payload),
                ("infra/docker/deployment-source-manifest.json", new_manifest_payload),
            ])
            archive_digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            original_write_owner = guard.write_deployment_owner
            failed = False

            def fail_new_owner(path, http_root, *, source_manifest_sha256=None):
                nonlocal failed
                if source_manifest_sha256 == new_digest and not failed:
                    failed = True
                    raise guard.GuardError("injected owner fsync failure")
                return original_write_owner(
                    path, http_root,
                    source_manifest_sha256=source_manifest_sha256,
                )

            with mock.patch.object(
                guard, "quiesce_for_source_update", return_value=True,
            ), mock.patch.object(
                guard, "write_deployment_owner", side_effect=fail_new_owner,
            ), redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                with self.assertRaisesRegex(guard.GuardError, "owner fsync"):
                    guard.run_locked_archive(
                        root / ".deployment.lock", root, archive, archive_digest,
                        new_digest, runtime="docker", state_root=state,
                        _ownership_target=(os.getuid(), os.getgid()),
                    )
            self.assertTrue((state / guard.PENDING_SOURCE_UPDATE_NAME).is_file())
            self.assertTrue((root / ".sync-code-in-progress").is_file())
            self.assertEqual(new_manifest_payload, manifest.read_bytes())
            self.assertEqual(
                old_digest,
                json.loads((state / "deployment-owner.json").read_text())["source_manifest_sha256"],
            )

            with mock.patch.object(
                guard, "quiesce_for_source_update", return_value=True,
            ), redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                guard.run_locked_archive(
                    root / ".deployment.lock", root, archive, archive_digest,
                    new_digest, runtime="docker", state_root=state,
                    _ownership_target=(os.getuid(), os.getgid()),
                )
            self.assertFalse((state / guard.PENDING_SOURCE_UPDATE_NAME).exists())
            self.assertFalse((root / ".sync-code-in-progress").exists())
            self.assertEqual(
                new_digest,
                json.loads((state / "deployment-owner.json").read_text())["source_manifest_sha256"],
            )

    def test_sync_owner_failure_recovers_old_prune_authority_from_pending_state(self):
        guard = guard_module()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            root = base / "html"
            state = base / "state"
            old = root / "tools/old.py"
            old.parent.mkdir(parents=True)
            state.mkdir()
            old.write_bytes(b"old\n")
            manifest = root / "infra/docker/deployment-source-manifest.json"
            manifest.parent.mkdir(parents=True)
            manifest.write_text(json.dumps({
                "schema_version": 1, "files": [{
                    "path": "tools/old.py", "type": "file", "target": None,
                    "sha256": hashlib.sha256(old.read_bytes()).hexdigest(),
                }],
            }) + "\n", encoding="ascii")
            old_digest = hashlib.sha256(manifest.read_bytes()).hexdigest()
            guard.write_deployment_owner(
                state / "deployment-owner.json", root,
                source_manifest_sha256=old_digest,
            )
            new_payload = b"new\n"
            new = root / "tools/new.py"
            new_digest_payload = (json.dumps({
                "schema_version": 1, "files": [{
                    "path": "tools/new.py", "type": "file", "target": None,
                    "sha256": hashlib.sha256(new_payload).hexdigest(),
                }],
            }) + "\n").encode("ascii")
            new_digest = hashlib.sha256(new_digest_payload).hexdigest()

            old_records = guard.begin_source_update(
                root, state, new_digest,
            )
            new.write_bytes(new_payload)
            manifest.write_bytes(new_digest_payload)
            with mock.patch.object(
                guard, "write_deployment_owner",
                side_effect=guard.GuardError("injected owner write failure"),
            ), self.assertRaisesRegex(guard.GuardError, "owner write"):
                guard.finalize_source_update(
                    root, state, old_records,
                    expected_new_manifest_sha256=new_digest,
                    docker_managed=True,
                    _ownership_target=(os.getuid(), os.getgid()),
                )
            recovered = guard.begin_source_update(root, state, new_digest)
            self.assertEqual(set(old_records), set(recovered))
            guard.finalize_source_update(
                root, state, recovered,
                expected_new_manifest_sha256=new_digest,
                docker_managed=True,
                _ownership_target=(os.getuid(), os.getgid()),
            )
            self.assertFalse(old.exists())
            self.assertFalse((state / guard.PENDING_SOURCE_UPDATE_NAME).exists())

    def test_sync_finalize_prunes_only_owner_authenticated_stale_source(self):
        guard = guard_module()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            root = base / "html"
            state = base / "state"
            old = root / "tools/old.py"
            old.parent.mkdir(parents=True)
            state.mkdir()
            old.write_bytes(b"old\n")
            manifest = root / "infra/docker/deployment-source-manifest.json"
            manifest.parent.mkdir(parents=True)
            manifest.write_text(json.dumps({
                "schema_version": 1,
                "files": [{
                    "path": "tools/old.py", "type": "file", "target": None,
                    "sha256": hashlib.sha256(old.read_bytes()).hexdigest(),
                }],
            }) + "\n", encoding="ascii")
            guard.write_deployment_owner(
                state / "deployment-owner.json", root,
                source_manifest_sha256=hashlib.sha256(manifest.read_bytes()).hexdigest(),
            )
            old_records, bound = guard._trusted_old_source_records(root, state)
            self.assertRegex(bound, r"^[0-9a-f]{64}$")

            new = root / "tools/new.py"
            new.write_bytes(b"new\n")
            manifest.write_text(json.dumps({
                "schema_version": 1,
                "files": [{
                    "path": "tools/new.py", "type": "file", "target": None,
                    "sha256": hashlib.sha256(new.read_bytes()).hexdigest(),
                }],
            }) + "\n", encoding="ascii")
            guard._finalize_live_source_update(
                root, state, old_records, docker_managed=True,
                _ownership_target=(os.getuid(), os.getgid()),
            )
            self.assertFalse(old.exists())
            owner = json.loads(
                (state / "deployment-owner.json").read_text(encoding="utf-8")
            )
            self.assertEqual(
                hashlib.sha256(manifest.read_bytes()).hexdigest(),
                owner["source_manifest_sha256"],
            )

    def test_interrupted_sync_can_resume_with_old_receipt_and_new_member_bytes(self):
        guard = guard_module()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            root = base / "html"
            state = base / "state"
            source = root / "tools/source.py"
            source.parent.mkdir(parents=True)
            state.mkdir()
            source.write_bytes(b"old\n")
            manifest = root / "infra/docker/deployment-source-manifest.json"
            manifest.parent.mkdir(parents=True)
            manifest.write_text(json.dumps({
                "schema_version": 1,
                "files": [{
                    "path": "tools/source.py", "type": "file", "target": None,
                    "sha256": hashlib.sha256(b"old\n").hexdigest(),
                }],
            }) + "\n", encoding="ascii")
            guard.write_deployment_owner(
                state / "deployment-owner.json", root,
                source_manifest_sha256=hashlib.sha256(manifest.read_bytes()).hexdigest(),
            )
            # Simulate a killed first rsync after replacing one source member
            # but before publishing the new manifest.
            source.write_bytes(b"new\n")
            old_records, _digest = guard._trusted_old_source_records(root, state)
            manifest.write_text(json.dumps({
                "schema_version": 1,
                "files": [{
                    "path": "tools/source.py", "type": "file", "target": None,
                    "sha256": hashlib.sha256(b"new\n").hexdigest(),
                }],
            }) + "\n", encoding="ascii")
            guard._finalize_live_source_update(
                root, state, old_records, docker_managed=True,
                _ownership_target=(os.getuid(), os.getgid()),
            )
            self.assertEqual(b"new\n", source.read_bytes())

    def test_archive_mode_safely_bootstraps_missing_deployment_root(self):
        guard = guard_module()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            (base / "var").mkdir()
            root = base / "var/www/html"
            state = base / "state"
            state.mkdir()
            payload = b"new\n"
            archive_path = base / "payload.tar.gz"
            manifest_payload = json.dumps({
                "schema_version": 1,
                "files": [{
                    "path": "tools/new.py", "type": "file", "target": None,
                    "sha256": hashlib.sha256(payload).hexdigest(),
                }],
            }).encode("ascii")
            self._write_archive(archive_path, [
                ("tools/new.py", payload),
                ("infra/docker/deployment-source-manifest.json", manifest_payload),
            ])
            with mock.patch.object(
                guard, "quiesce_for_source_update", return_value=False,
            ), redirect_stdout(io.StringIO()):
                guard.run_locked_archive(
                    root / ".deployment.lock", root, archive_path,
                    hashlib.sha256(archive_path.read_bytes()).hexdigest(),
                    hashlib.sha256(manifest_payload).hexdigest(),
                    state_root=state,
                )
            self.assertTrue(root.is_dir())
            self.assertTrue(root.parent.is_dir())
            self.assertEqual(payload, (root / "tools/new.py").read_bytes())

    def test_archive_deploy_uses_guard_bytes_bound_inside_tested_archive(self):
        approved = b"print('approved archive guard')\n"
        manifest = json.dumps({
            "schema_version": 1,
            "files": [{
                "path": "tools/deployment_prewrite_guard.py",
                "type": "file", "target": None,
                "sha256": hashlib.sha256(approved).hexdigest(),
            }],
        }).encode("ascii")
        with tempfile.TemporaryDirectory() as directory:
            archive_path = Path(directory) / "upload.tar.gz"
            with tarfile.open(archive_path, "w:gz") as archive:
                for name, payload in (
                    ("./tools/deployment_prewrite_guard.py", approved),
                    ("./infra/docker/deployment-source-manifest.json", manifest),
                ):
                    member = tarfile.TarInfo(name)
                    member.size = len(payload)
                    archive.addfile(member, io.BytesIO(payload))
            frozen = UPLOAD.deployment_guard_source_from_archive(archive_path)
        self.assertEqual(approved.decode("utf-8"), frozen)
        args = upload_args(runtime="docker")
        args.deployment_guard_source = frozen
        payload = UPLOAD.deployment_payload_command(
            args, "/tmp/customer-upload.tar.gz", "a" * 64,
        )
        self.assertNotIn("approved archive guard", payload)
        self.assertEqual(["sudo", "-n", "python3", "-"], shlex.split(payload)[:4])

    def test_large_guard_runs_through_short_remote_shell_command(self):
        source = "print('large guard started')\n" + ("# padding\n" * 14000)
        self.assertGreater(len(source.encode("utf-8")), 131072)
        args = upload_args(deployment_guard_source=source, no_sudo=True)
        payload = UPLOAD.deployment_payload_command(
            args, "/tmp/customer-upload.tar.gz", "a" * 64,
        )
        remote = shlex.split(payload)
        self.assertLess(len(payload.encode("utf-8")), 4096)
        self.assertNotIn(source, payload)
        self.assertEqual(["python3", "-"], remote[:2])
        completed = subprocess.run(
            ["sh", "-c", payload], input=source,
            text=True, capture_output=True, check=False,
        )
        self.assertEqual(0, completed.returncode, completed.stderr)
        self.assertEqual("large guard started\n", completed.stdout)

    def test_fixed_169715_byte_guard_starts_from_short_archive_command(self):
        # Retain the original AIR failure size as independent input. A source
        # revision may grow; its byte count is not the deployment contract.
        prefix = "import argparse\nargparse.ArgumentParser().parse_args()\n"
        source = prefix + "#" + "x" * (169715 - len(prefix.encode("utf-8")) - 2) + "\n"
        self.assertEqual(169715, len(source.encode("utf-8")))
        self._assert_real_guard_short_archive_help(source)

    def test_actual_current_large_guard_starts_from_short_archive_command(self):
        source = (TOOLS / "deployment_prewrite_guard.py").read_text(
            encoding="utf-8",
        )
        # Independent Linux MAX_ARG_STRLEN regression threshold, not copied
        # from the current implementation's computed file length.
        self.assertGreater(len(source.encode("utf-8")), 131072)
        self._assert_real_guard_short_archive_help(source)

    def _assert_real_guard_short_archive_help(self, source):
        with tempfile.TemporaryDirectory() as directory:
            args = upload_args(
                deployment_guard_source=source, no_sudo=True,
                remote_root=directory,
            )
            payload = UPLOAD.deployment_payload_command(
                args, "/tmp/nonexistent-archive.tar.gz", "a" * 64,
            )
            self.assertLess(len(payload.encode("utf-8")), 4096)
            # --help exits during parsing, before lock or live-root writes;
            # this still proves the complete real guard starts via SSH shell.
            completed = subprocess.run(
                ["sh", "-c", payload + " --help"], input=source,
                text=True, capture_output=True, check=False,
            )
            self.assertEqual(0, completed.returncode, completed.stderr)
            self.assertIn("usage:", completed.stdout.lower())
            self.assertEqual([], list(Path(directory).iterdir()))

    def test_extract_payload_holds_lock_and_clears_marker_only_after_tar(self):
        payload = UPLOAD.deployment_payload_command(
            upload_args(), "/tmp/customer-upload.tar.gz", "a" * 64,
        )
        remote = shlex.split(payload)
        self.assertEqual(["sudo", "-n", "python3", "-"], remote[:4])
        self.assertLess(len(payload.encode("utf-8")), 4096)
        self.assertNotIn("/bin/sh", remote)
        self.assertNotIn("tar", remote)
        self.assertIn("--archive", remote)
        self.assertEqual(
            "/tmp/customer-upload.tar.gz",
            remote[remote.index("--archive") + 1],
        )
        self.assertEqual("a" * 64, remote[remote.index("--archive-sha256") + 1])
        self.assertEqual(
            "/var/www/html/.deployment.lock",
            remote[remote.index("--lock") + 1],
        )

    def test_upload_without_deploy_does_not_execute_remote_lock(self):
        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory) / "customer-upload.tar.gz"
            archive.write_bytes(b"payload")
            digest = hashlib.sha256(b"payload").hexdigest()
            args = upload_args(deploy=False, output=archive)
            with (
                mock.patch.object(UPLOAD, "remote_sha256", return_value=digest),
                mock.patch.object(UPLOAD, "run") as run,
                redirect_stdout(io.StringIO()),
            ):
                UPLOAD.upload(args, archive)
        run.assert_not_called()

    def test_deploy_executes_one_locked_remote_command(self):
        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory) / "customer-upload.tar.gz"
            archive.write_bytes(b"payload")
            digest = hashlib.sha256(b"payload").hexdigest()
            args = upload_args(deploy=True)
            with (
                mock.patch.object(UPLOAD, "remote_sha256", return_value=digest),
                mock.patch.object(UPLOAD, "run", return_value="") as run,
                redirect_stdout(io.StringIO()),
            ):
                UPLOAD.upload(args, archive)
        run.assert_called_once()
        command = run.call_args.args[0]
        self.assertEqual("ssh", command[0])
        remote = shlex.split(command[-1])
        self.assertEqual(["sudo", "-n", "python3", "-"], remote[:4])
        self.assertLess(len(command[-1].encode("utf-8")), 4096)
        self.assertIn("--archive", remote)
        self.assertIn("/var/www/html/.deployment.lock", remote)
        self.assertEqual(args.deployment_guard_source, run.call_args.kwargs["input_text"])

    def test_managed_container_archive_deploy_only_recommends_image_rebuild(self):
        args = upload_args(deploy=True)
        args.project = "customer"
        args.dry_run = False
        args.output = Path("/tmp/customer-upload.tar.gz")
        args.no_sudo = False
        project = Path("/tmp/customer")

        @contextmanager
        def frozen(archive):
            yield archive, "c" * 64

        def deployed(current_args, _archive, *, expected_sha256=None):
            self.assertEqual("c" * 64, expected_sha256)
            current_args.docker_rebuild_required = True
            return "/tmp/customer-upload.tar.gz"

        output = io.StringIO()
        with mock.patch.object(
            UPLOAD, "parse_args", return_value=args,
        ), mock.patch.object(
            UPLOAD.package_core, "resolve_project", return_value=project,
        ), mock.patch.object(UPLOAD, "resolve_apps_policy"), \
                mock.patch.object(UPLOAD, "run_predeploy_test_gate"), \
                mock.patch.object(
                    UPLOAD.package_core, "create_package", return_value=args.output,
                ), mock.patch.object(
                    UPLOAD, "frozen_archive_for_upload", side_effect=frozen,
                ), mock.patch.object(UPLOAD, "verify_predeploy_test_approval"), \
                mock.patch.object(
                    UPLOAD, "deployment_guard_source_from_archive",
                    return_value="# approved guard\n",
                ), \
                mock.patch.object(
                    UPLOAD, "deployment_source_manifest_sha256_from_archive",
                    return_value="a" * 64,
                ), \
                mock.patch.object(UPLOAD, "upload", side_effect=deployed), \
                redirect_stdout(output), redirect_stderr(io.StringIO()):
            self.assertEqual(0, UPLOAD.main([]))
        rendered = output.getvalue()
        self.assertIn("./infra/docker/deploy.sh deploy", rendered)
        self.assertNotIn("python3 11-load.py", rendered)


if __name__ == "__main__":
    unittest.main()
