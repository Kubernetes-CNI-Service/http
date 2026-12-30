#!/usr/bin/env python3
"""IB switch upgrade v2: OS/BIOS/CPLD with the fleet engine (owner 2026-10-23).

The only IB switch upgrade entry since v3.1.9 A6 (R-015 retired v1, the former upgrade.py
with its driver, inputs, pipeline and scp modules). Inputs, credentials, canary rules, prechecks
and verification follow v1; the engine is new: a main process with check, upgrade and probe workers, reboot probing
through two queues (ping, TCP/22, SSH boot_id, nvued, `nv show system version`), and OS
images distributed according to the ztp-server link (relay per OOB leaf below 10G,
staggered direct pulls at 10G and above). Every package is staged in /home/admin and
verified on the switch before installation. The read-only precheck is --plan (the v1
--inspect-only retired with v1). An interactive upgrade tries the management key first.
A needed switch password is checked by a password-only login that writes nothing before the upgrade fan-out; a refusal asks
again, three attempts in all (field 2026-10-24).

  upgrade.py --project <dir>                  plan only: precheck, link, groups (no writes)
  upgrade.py --project <dir> --upgrade -y     upgrade
  ... --push                                   the ztp-server pushes, switches forward (v3.1.6 U10)
  ... --pin-unknown-host-keys                  first registration of never-pinned host keys (v3.1.6 U7)
  upgrade.py --project <dir> --refresh-host-key <switch>   refresh only: one changed host key (v3.1.9 R-023)
  ... --json                                   the run report as JSON on stdout (v3.1.9 A6P G3)
"""
from __future__ import annotations

import argparse
import copy
import csv
from datetime import datetime, timezone
import getpass
import hashlib
import importlib
from importlib import metadata
import json
import os
import shutil
import stat
from pathlib import Path
import re
import secrets
import signal
import sys
import threading
import warnings

VERSION = "ibsw-upgrade 2026-10-23"
_RAW_ENTRY = Path(os.path.abspath(__file__))
ENTRY = _RAW_ENTRY.resolve()
REPOSITORY = ENTRY.parents[3]
TOOLS = REPOSITORY / "tools"
for _root in (REPOSITORY, TOOLS):
    if str(_root) not in sys.path:
        sys.path.insert(0, str(_root))


def _invocation_entry() -> Path:
    if sys.argv and sys.argv[0]:
        cand = Path(os.path.abspath(sys.argv[0]))
        try:
            if cand.exists() and cand.resolve() == ENTRY:
                return cand
        except OSError:
            pass
    return _RAW_ENTRY if _RAW_ENTRY.exists() else ENTRY


def _launched_via_nvlink() -> bool:
    if sys.argv and sys.argv[0]:
        if "nvlink" in Path(os.path.abspath(sys.argv[0])).parts:
            return True
    return "nvlink" in _RAW_ENTRY.parts

COMPONENTS = ("os", "bios", "cpld")
EXIT_BAD_INPUT, EXIT_BUSY = 2, 75
PASSWORD_ATTEMPTS = 3                       # like upgrade.py: re-asked after an explicit refusal, three in all
NOT_OFFERED = {"CONNECT_FAILED", "CONNECT_TIMEOUT", "HANDSHAKE_FAILED", "HOST_KEY_UNKNOWN", "HOST_KEY_MISMATCH"}
RUN_DIRECTORY_NAME = "xdr-upgrade-logs"            # v3.1.9 A6, owner 11-05: no version in script or log names
FORMER_RUN_DIRECTORY_NAME = "xdr-upgrade-v2-logs"  # v3.1.4-v3.1.9 runs stay there; only canary-routes.jsonl moves
_RUNTIME_VENV_PATHS = ("~/.venvs/http/ibsw-upgrade", "~/.venv-upgrade")
_RUNTIME_VENV_MARKER = "IBSW_UPGRADE_VENV_REEXEC"
from fleet_ssh import SSH_RUNTIME_PINS
_RUNTIME_DISTRIBUTIONS = (*SSH_RUNTIME_PINS, ("PyYAML", None))


def _runtime_problems(version):
    problems = []
    for name, expected in _RUNTIME_DISTRIBUTIONS:
        try:
            installed = version(name)
        except metadata.PackageNotFoundError:
            installed = None
        if installed is None or (expected is not None and installed != expected):
            problems.append(name)
    return problems


def _runtime_venv_candidates():
    return tuple(Path(os.path.expanduser(path)) for path in _RUNTIME_VENV_PATHS)


def _audited_runtime_venv(venv):
    """The v1 bounded ownership/mode/layout audit, using v2's own distribution list."""
    import grp
    import pwd
    uid = os.geteuid()
    account = pwd.getpwuid(uid)
    def safe(info):
        if info.st_uid not in (0, uid) or info.st_mode & stat.S_IWOTH:
            return False
        if info.st_mode & stat.S_IWGRP:
            try:
                group = grp.getgrgid(info.st_gid)
            except KeyError:
                return False
            return (info.st_gid == account.pw_gid and group.gr_name == account.pw_name
                    and all(member == account.pw_name for member in group.gr_mem))
        return True
    venv, home = Path(venv), Path(os.path.expanduser("~"))
    try:
        if not venv.is_absolute():
            return None, "not absolute"
        paths = [parent for parent in venv.parents if parent != home and parent.is_relative_to(home)]
        paths += [venv, venv / "bin", venv / "lib"]
        sites = sorted((venv / "lib").glob("python3.*/site-packages"))
        if len(sites) != 1:
            return None, "needs exactly one site-packages"
        paths += [sites[0].parent, sites[0]]
        for path in paths:
            info = os.lstat(path)
            if not stat.S_ISDIR(info.st_mode) or not safe(info):
                return None, "unsafe directory"
        config = os.lstat(venv / "pyvenv.cfg")
        python = venv / "bin/python3"
        executable = os.stat(python)
        if (not stat.S_ISREG(config.st_mode) or not safe(config)
                or not stat.S_ISREG(executable.st_mode) or not safe(executable)
                or not os.access(python, os.X_OK)):
            return None, "unsafe runtime files"
        def version(name):
            found = [item.version for item in metadata.distributions(name=name, path=[str(sites[0])])]
            if len(found) != 1:
                raise metadata.PackageNotFoundError(name)
            return found[0]
        if _runtime_problems(version):
            return None, "runtime distributions do not match"
    except (OSError, ValueError, UnicodeError):
        return None, "runtime unreadable"
    return str(python), "usable"


def _reexec_in_runtime_venv(argv=None):
    """Identity has already switched; exec preserves original args and inheritable FDs."""
    args = tuple(sys.argv[1:] if argv is None else argv)
    if any(arg in ("-h", "--help", "--version") for arg in args):
        return "NOT_NEEDED"
    switched = os.environ.pop(_RUNTIME_VENV_MARKER, None) is not None
    if not _runtime_problems(metadata.version):
        return "NOT_NEEDED"
    if not switched:
        for venv in _runtime_venv_candidates():
            python, _reason = _audited_runtime_venv(venv)
            if python is None:
                continue
            environment = dict(os.environ, **{_RUNTIME_VENV_MARKER: "1"})
            options = ["-B"] if sys.flags.dont_write_bytecode else []
            print(f"[RUNTIME] re-running once with fixed venv {venv}; arguments unchanged", file=sys.stderr)
            try:
                os.execve(python, [python, *options, sys.argv[0], *args], environment)
            except OSError:
                continue
    print("ERROR: pinned SSH runtime and PyYAML unavailable; use a matching fixed venv: "
          + ", ".join(_RUNTIME_VENV_PATHS) + "; nothing was installed automatically", file=sys.stderr)
    return "NO_CANDIDATE"


def _fd_operator_bootstrap():
    """Fixed system Python only; never select an operator venv as root."""
    python = Path("/usr/bin/python3")
    try:
        target = python.resolve(strict=True)
        if target.parent != python.parent:
            return None
        for path in (python.parent.parent, python.parent, target):
            info = path.lstat()
            if info.st_uid != 0 or info.st_mode & 0o022:
                return None
            if not (stat.S_ISREG(info.st_mode) if path == target else stat.S_ISDIR(info.st_mode)):
                return None
        return str(python) if os.access(python, os.X_OK) else None
    except (OSError, RuntimeError):
        return None


def _run_fd_in_operator_venv(argv, fd):
    """Hand off only the named pipe, once, to an audited runtime of the current operator."""
    import subprocess
    if os.geteuid() != 0 and _RUNTIME_VENV_MARKER not in os.environ:
        for venv in _runtime_venv_candidates():
            python, _ = _audited_runtime_venv(venv)
            if python is None:
                continue
            try:
                child = subprocess.Popen([python, "-I", "-B", str(ENTRY), *argv],
                                         stdin=subprocess.DEVNULL, close_fds=True, pass_fds=(fd,),
                                         env=dict(os.environ, **{_RUNTIME_VENV_MARKER: "1"}),
                                         start_new_session=True)
            except OSError:
                continue
            os.close(fd)  # only the final entry owns the read end after a successful spawn
            previous = {}
            try:
                for number in (signal.SIGINT, signal.SIGTERM):
                    previous[number] = signal.signal(number, lambda sig, _frame: child.send_signal(sig))
                code = child.wait()
            finally:
                for number, handler in previous.items():
                    signal.signal(number, handler)
            return code if code >= 0 else 128 - code
    print("ERROR: start the FD operation in the pinned runtime; no descriptor sent across exec", file=sys.stderr)
    return EXIT_BAD_INPUT


def _runtime_locked_files(locked_type, out):
    locked = []
    for name, _expected in _RUNTIME_DISTRIBUTIONS:
        distribution = metadata.distribution(name)
        files = distribution.files
        if files is None:
            print(f"[LOCK] WARN {name}: no RECORD; its files are not locked", file=out)
            continue
        for item in files:
            if "__pycache__" in item.parts:
                continue
            path = distribution.locate_file(item)
            try:
                locked.append(locked_type.read(name, path))
            except OSError:
                continue
    return locked


class _BadArguments(SystemExit):
    """An argparse error already written out (I-001): exit code 2. run() returns it like any other input error;
    main()'s parse before the identity step ends the process with the same code."""


class _Parser(argparse.ArgumentParser):
    """I-001 (v3.1.9 A5): argparse's own reason, a correct-form line taken from this parser's usage (an unknown
    option gets the closest real one) and the usage line, written to `out` (sys.stderr when None); no
    read-only-inspection prefix."""

    _RETIRED_OPTIONS = {
        "-v": "verbose flag -v/--verbose was retired in v3.1.22; standard clear output is always enabled",
        "--verbose": "verbose flag -v/--verbose was retired in v3.1.22; standard clear output is always enabled",
        "--force": "ambiguous --force was retired in v3.1.22; correct form: --allow-unhealthy (health-only override)",
    }

    def parse_known_args(self, args=None, namespace=None):
        eff = list(sys.argv[1:] if args is None else args)
        head = eff[:eff.index("--")] if "--" in eff else eff
        if "-h" not in head and "--help" not in head:
            for tok in head:
                opt = tok.split("=", 1)[0] if tok.startswith("--") and "=" in tok else tok
                if opt in self._RETIRED_OPTIONS:
                    usage = self.format_usage()
                    print(f"ERROR: {self._RETIRED_OPTIONS[opt]}\n{usage}", end="", file=self.out or sys.stderr)
                    raise _BadArguments(EXIT_BAD_INPUT)
        return super().parse_known_args(eff, namespace)

    def error(self, message):
        import difflib
        import re
        usage = self.format_usage()
        if message.startswith("argument "):
            names = message[len("argument "):].split(":", 1)[0].split("/")
            found = [match.group(1) for name in names
                     for match in [re.search(r"\[(" + re.escape(name) + r"(?: [^\[\]]*)?)\]", usage)] if match]
            form = found[0] if found else names[-1]
        else:
            known = [option for action in self._actions if action.help != argparse.SUPPRESS
                     for option in action.option_strings]    # every real option, long forms too; never a hidden one
            unknown = dict.fromkeys(token.split("=", 1)[0] for token in message.split(": ", 1)[-1].split())
            hints = [f"{close[0]} (upgrade.py has no {token})" for token in unknown if token not in known    # 0.7: --apply gets no hint
                     for close in [[option for option in difflib.get_close_matches(token, known, cutoff=0.7)
                                    if option != token]] if close]    # a real option is never called missing
            form = ", ".join(hints) or "only the options in the usage line below (upgrade.py --help explains each)"
        print(f"ERROR: {message}\ncorrect form: {form}\n{usage}", end="", file=self.out or sys.stderr)
        raise _BadArguments(EXIT_BAD_INPUT)


def _git_source_commit(root):
    """Read 40-hex Git HEAD commit using low-level OS file descriptors without subprocess."""
    import re
    try:
        git_dir = root / ".git"
        st = git_dir.lstat()
        if not stat.S_ISDIR(st.st_mode):
            return None
        head_fd = os.open(git_dir / "HEAD", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        with os.fdopen(head_fd, "rb") as stream:
            head_raw = stream.read(256).decode("ascii", errors="strict").strip()
        if re.fullmatch(r"[0-9a-f]{40}", head_raw):
            return head_raw
        if head_raw.startswith("ref: "):
            ref_rel = head_raw[5:].strip()
            if not ref_rel.startswith("refs/") or ".." in ref_rel.split("/"):
                return None
            ref_path = git_dir / ref_rel
            if ref_path.is_file() and not ref_path.is_symlink():
                ref_fd = os.open(ref_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
                with os.fdopen(ref_fd, "rb") as stream:
                    sha = stream.read(128).decode("ascii", errors="strict").strip()
                if re.fullmatch(r"[0-9a-f]{40}", sha):
                    return sha
    except (OSError, ValueError, UnicodeError):
        return None
    return None


def _trusted_native_version_source_commit():
    """Return committed release SHA on legacy non-git installs; git checkouts use built-in revision."""
    import re
    root = REPOSITORY
    stamp = root / ".native-source-installed.lock"
    carrier = root / "deployment-source-provenance.json"

    def identity(st):
        return (st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_nlink,
                st.st_size, st.st_mtime_ns, st.st_ctime_ns)

    def read(path, limit, mode=None):
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        with os.fdopen(fd, "rb") as source:
            st = os.fstat(fd)
            if (not stat.S_ISREG(st.st_mode) or st.st_uid != uid or st.st_mode & 0o022
                    or st.st_nlink != 1 or not 0 < st.st_size <= limit
                    or (mode is not None and stat.S_IMODE(st.st_mode) != mode)):
                raise ValueError("not a committed install file")
            raw = source.read(st.st_size + 1)
            if len(raw) != st.st_size or identity(st) != identity(path.lstat()):
                raise ValueError("install file changed")
            return raw

    try:
        if not _legacy_native_version_installed() or root != root.resolve(strict=True):
            return None
        uid = root.stat().st_uid
        if uid not in (0, os.geteuid()) or root.stat().st_mode & 0o022 or stamp.lstat().st_uid != uid:
            return None
        paths = (root, stamp, carrier)
        before = tuple(identity(p.lstat()) for p in paths)
        raw = read(carrier, 4096, 0o600)
        rec = json.loads(raw.decode("ascii"))
        if (not isinstance(rec, dict)
                or type(rec.get("schema_version")) is not int or rec.get("schema_version") != 1
                or not re.fullmatch(r"[0-9a-f]{40}", str(rec.get("source_commit") or ""))
                or before != tuple(identity(p.lstat()) for p in paths)):
            return None
        return rec["source_commit"]
    except (OSError, ValueError, TypeError, RuntimeError):
        return None


def _legacy_native_version_installed():
    # A successful native install can explain "unknown", never a source SHA.
    root = REPOSITORY
    try:
        if os.path.lexists(root / ".git"):
            return False
        stamp = (root / ".native-source-installed.lock").lstat()
    except OSError:
        return False
    return stat.S_ISREG(stamp.st_mode) and stamp.st_nlink == 1 and stamp.st_size == 0


class _InstalledVersionAction(argparse.Action):
    def __init__(self, option_strings, dest, *, version, help=None):
        self.version = version
        super().__init__(option_strings, dest, nargs=0, default=argparse.SUPPRESS, help=help)

    def __call__(self, parser, namespace, values, option_string=None):
        commit = _trusted_native_version_source_commit()
        valid = (type(commit) is str and len(commit) == 40
                 and all(character in "0123456789abcdef" for character in commit))
        if valid:
            print(f"{self.version} (source commit {commit})")
        elif _legacy_native_version_installed():
            print(f"{self.version} (source commit unknown)")
        else:
            print(self.version)
        parser.exit()


def _parse_credentials_fd(value):
    try:
        fd = int(value)
    except ValueError:
        fd = -1
    if not 3 <= fd <= 0x7fffffff:
        raise argparse.ArgumentTypeError("expected an inherited pipe descriptor (integer >= 3)")
    return fd


def parser(out=None):
    p = _Parser(prog="upgrade.py", allow_abbrev=False,
                description="IB/NVLink switch upgrade v2 (plan by default; --upgrade -y to change switches)")
    p.out = out
    mode = p.add_argument_group("mode")
    mode.add_argument("--plan", action="store_true", help="precheck and print the plan; never writes a switch (default)")
    mode.add_argument("--upgrade", action="store_true", help="upgrade the selected components")
    mode.add_argument("-y", "--yes", action="store_true", help="confirm --upgrade")
    mode.add_argument("--version", action=_InstalledVersionAction, version=VERSION, help="print the version and exit")
    mode.add_argument("--json", action="store_true",
                      help="also print the run report (run-report.json) as JSON on stdout; the summary stays on stderr")
    parts = p.add_argument_group("components (default: all three, in the order os -> bios -> cpld)")
    for name in COMPONENTS:
        parts.add_argument("--" + name, action="store_true", help=f"select {name.upper()}")
    parts.add_argument("--all-components", dest="all", action="store_true", help="select os, bios and cpld")
    parts.add_argument("--all", "-A", dest="all", action="store_true", help=argparse.SUPPRESS)
    parts.add_argument("--skip-canary", action="store_true", help="no canary switch per component")
    parts.add_argument("--allow-unhealthy", dest="force", action="store_true",
                       help="health-only override (the observation is still recorded)")
    inputs = p.add_argument_group("inputs")
    inputs.add_argument("--project-dir", dest="project_dir", metavar="DIR",
                        help="project directory with 02-devices_config.csv and 01-global.yaml")
    inputs.add_argument("--project", help="project directory with 02-devices_config.csv and 01-global.yaml")
    inputs.add_argument("--device-type", choices=("ib", "nvl"), default=None,
                        help="filter switch family in CSV: ib (InfiniBand NVOS) or nvl (NVLink NVOS)")
    inputs.add_argument("--devices-file", dest="ib_csv", metavar="PATH",
                        help="device CSV file path (default: project CSV or ib.csv/nvsw.csv next to this script)")
    inputs.add_argument("--ib-csv", dest="ib_csv", help="device CSV (default: project CSV or ib.csv next to this script)")
    inputs.add_argument("--global-file", dest="global_path", metavar="FILE", help="01-global.yaml file path")
    inputs.add_argument("--global", dest="global_path", help=argparse.SUPPRESS)
    inputs.add_argument("--devices", help="switches to work on, a comma list; each item is literal text with * "
                                          "(ew-leaf*), a digit range with both ends the same width (ew-leaf[001-039]) "
                                          "or a single-letter range, case-sensitive (ib-pod[a-d]); an item without "
                                          "'.' is compared with the short host name (default: every IB/NVL row)")
    inputs.add_argument("--p2p", help="P2P XLSX/DOT/CSV with the eth0/mgmt links (default: p2p.xlsx in the project)")
    inputs.add_argument("--package-dir", help="override upgrade.package_dir")
    inputs.add_argument("--inventory-checked", action="store_true", help=argparse.SUPPRESS)
    inputs.add_argument("--local-dir", default="/home/admin", help="package/step directory on the switch")
    auth = p.add_argument_group("credentials (the switch password is always typed, never an argument)")
    auth.add_argument("--known-hosts", default=str(Path.home() / ".ssh/known_hosts"),
                      help="known_hosts that pins the switch host keys (default: ~/.ssh/known_hosts)")
    auth.add_argument("--user", default="admin", help="switch account (default: admin)")
    auth.add_argument("--identity", help="management private key (with --management-public-key)")
    auth.add_argument("--management-public-key", help="management public key")
    auth.add_argument("--password", action="store_true", help="--plan: also ask for the switch password")
    auth.add_argument("--credentials-fd", metavar="N", type=_parse_credentials_fd,
                      help="HTTP/SCP or --push plan (read-only); HTTP/SCP --upgrade --yes or --upgrade --yes --push: inherited JSON pipe with switch_password "
                           "(also scp_password for an SCP upgrade); "
                           "normal project and device selection. Key first, no prompts; pipe handoff is limited to "
                           "the verified project operator and approved Python interpreters")
    auth.add_argument("--pin-unknown-host-keys", action="store_true",
                      help="add the host key of a switch that has no known_hosts entry at all, after its hostname and "
                           "eth0 MAC match the inventory (--known-hosts must be your ~/.ssh/known_hosts)")
    auth.add_argument("--refresh-host-key", metavar="HOST",
                      help="refresh only, nothing is upgraded: one selected switch whose host key changed; after a "
                           "key-only login whose hostname and eth0 MAC match the inventory, its address is replaced "
                           "in your ~/.ssh/known_hosts (not with --upgrade, --pin-unknown-host-keys, --push, --plan "
                           "or --password)")
    pull = p.add_argument_group("how packages reach the switches")
    pull.add_argument("--push", action="store_true",
                      help="the ztp-server pushes each package over SSH and the switches forward it between "
                           "themselves; no switch connects to the server (--method is then ignored)")
    pull.add_argument("--method", choices=("http", "scp"),
                      help="how a switch fetches its packages from the ztp-server (default: http)")
    pull.add_argument("--mgmt-server", help="scp: ztp-server address")
    pull.add_argument("--mgmt-user", help="scp: ztp-server account")
    pull.add_argument("--mgmt-port", type=int, default=22, help="scp: ztp-server SSH port (default: 22)")
    pull.add_argument("--scp-known-hosts", help="scp: known_hosts that pins the ztp-server host key")
    tune = p.add_argument_group("link and concurrency")
    tune.add_argument("--server-link", choices=("1G", "2G", "10G", "20G", "25G", "40G", "50G", "100G", "200G", "400G"),
                      help="override the detected ztp-server link speed")
    tune.add_argument("--in-flight", type=int, default=64,
                      help="switches between dispatch and verification (1-128; default: %(default)s)")
    tune.add_argument("--check-workers", type=int, default=32,
                      help="parallel prechecks and post-upgrade verifications (1-64; default: %(default)s)")
    tune.add_argument("--upgrade-workers", type=int, default=48,
                      help="parallel upgrade dispatches, per component (1-64; default: %(default)s)")
    tune.add_argument("--probe-workers", type=int, default=32,
                      help="parallel reboot probes: ping, TCP/22 and SSH status reads (1-64; default: %(default)s)")
    tune.add_argument("--relay-fanout", type=int, default=4, help="switches one holder serves at a time")
    tune.add_argument("--relay-transfers", type=int, default=32, help="relay transfers at a time")
    tune.add_argument("--progress-seconds", type=float, default=30.0,
                      help="seconds between progress lines (default: 30)")
    return p


def _selected(args):
    picked = tuple(name for name in COMPONENTS if getattr(args, name))
    return COMPONENTS if args.all or not picked else picked


def _resolve_switch_family(args) -> tuple[str | None, str | None]:
    via_nvlink = _launched_via_nvlink()
    if args.device_type is not None:
        if via_nvlink and args.device_type != "nvl":
            return None, "nvlink/bringup/upgrade/upgrade.py only supports --device-type nvl"
        return args.device_type, None
    if via_nvlink:
        return "nvl", None
    if args.ib_csv and Path(args.ib_csv).name.casefold() == "nvsw.csv":
        return "nvl", None
    return "ib", None


def _validate(args):
    problems = []
    if getattr(args, "project_dir", None) and getattr(args, "project", None):
        if os.path.abspath(args.project_dir) != os.path.abspath(args.project):
            problems.append("cannot combine conflicting --project-dir and --project")
    if getattr(args, "project_dir", None) and not getattr(args, "project", None):
        args.project = args.project_dir
    _fam, fam_problem = _resolve_switch_family(args)
    if fam_problem:
        problems.append(fam_problem)
    args.device_selector = None
    if args.devices is not None:            # R-003 (WP-8): the shared selector, before any project input is read
        from tools.hostname_ranges import SelectorError, parse_selector
        try:
            args.device_selector = parse_selector(args.devices, option="--devices")
        except SelectorError as error:
            problems.append(str(error))
    args.refresh_selector = None
    if args.refresh_host_key is not None:   # R-023 (v3.1.9 A2b): one named switch, refresh only (D9-1 (a))
        from tools.hostname_ranges import SelectorError, parse_selector
        try:
            args.refresh_selector = parse_selector(args.refresh_host_key, option="--refresh-host-key")
        except SelectorError as error:
            problems.append(str(error))
        for option, given in (("--upgrade", args.upgrade), ("--pin-unknown-host-keys", args.pin_unknown_host_keys),
                              ("--push", args.push), ("--plan", args.plan), ("--password", args.password)):
            if given:
                problems.append(f"--refresh-host-key and {option} cannot be used together; correct form: "
                                "--refresh-host-key HOST alone (refresh only), then a separate run for the plan or "
                                "the upgrade")
    if args.refresh_host_key is not None and args.json:     # A6P G3: refresh-only writes no run report
        problems.append("--refresh-host-key and --json cannot be used together; correct form: --refresh-host-key "
                        "HOST alone (refresh only), then --json with a separate run for the plan or the upgrade")
    if args.upgrade and not args.yes:       # I-001: each combination error names its options and the form
        problems.append("--upgrade needs --yes; correct form: --upgrade --yes")
    if args.plan and args.upgrade:
        problems.append("choose --plan or --upgrade, not both; correct form: --plan (precheck only) or "
                        "--upgrade --yes (upgrade)")
    if bool(args.identity) != bool(args.management_public_key):
        problems.append("--identity and --management-public-key go together; correct form: --identity IDENTITY "
                        "--management-public-key MANAGEMENT_PUBLIC_KEY, or neither")
    if args.method == "scp" and not (args.mgmt_server and args.mgmt_user and args.scp_known_hosts):
        problems.append("--method scp needs --mgmt-server, --mgmt-user and --scp-known-hosts; correct form: "
                        "--method scp --mgmt-server MGMT_SERVER --mgmt-user MGMT_USER "
                        "--scp-known-hosts SCP_KNOWN_HOSTS")
    for name, low, high in (("in_flight", 1, 128), ("check_workers", 1, 64), ("upgrade_workers", 1, 64),
                            ("probe_workers", 1, 64), ("relay_fanout", 1, 8), ("relay_transfers", 1, 64)):
        if not low <= getattr(args, name) <= high:
            problems.append(f"--{name.replace('_', '-')} must be {low}..{high}")
    return problems


def _key_pair(args):
    if args.identity:
        return Path(args.identity), Path(args.management_public_key)
    for name in ("id_ed25519", "id_rsa"):
        private = Path.home() / ".ssh" / name
        if private.is_file() and private.with_suffix(".pub").is_file():
            return private, private.with_suffix(".pub")
    return None, None


def _ask(prompt, reader):
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            value = reader(prompt)
        except (EOFError, getpass.GetPassWarning):
            raise SystemExit("A terminal is required to type the password; nothing was changed.") from None
    if not value:
        raise SystemExit("Empty password; nothing was changed.")
    return value


def _http_endpoints(document):
    """common.mgmt.http.address as one IPv4 or a list of IPv4 (owner 2026-10-24: Apache may listen on several
    addresses, one per ztp-server network). Each is validated like the project contract; duplicates removed."""
    from project_contract import validate_service_endpoint
    http = (((document.get("common") or {}).get("mgmt") or {}).get("http") or {}) if isinstance(document, dict) else {}
    raw = http.get("address") if isinstance(http, dict) else None
    values = raw if isinstance(raw, list) else [raw]
    if not values:
        raise ValueError("common.mgmt.http.address is an empty list")
    endpoints = []
    for index, value in enumerate(values):
        field = f"common.mgmt.http.address[{index}]" if isinstance(raw, list) else "common.mgmt.http"
        endpoint = validate_service_endpoint(value, http.get("port", 80), field=field)
        if endpoint.host not in [item.host for item in endpoints]:
            endpoints.append(endpoint)
    return endpoints, isinstance(raw, list)


class _InteractiveCredentials:
    """One command's shared SSH identity; only the switch answer changes, under the prompt lock."""
    __slots__ = ("user", "key", "key_fingerprint", "password")

    def __init__(self, identity):
        self.user, self.key, self.key_fingerprint = identity.user, identity.key, identity.key_fingerprint
        self.password = None


def _check_password(ops, devices, ssh):
    """One password-only login running `true` on the first selected switch that answers TCP/22 (field
    2026-10-24). Switches where the password could not be offered (no TCP/22, no SSH, host key not pinned
    or different) are passed over. Returns (hostname or None, "ACCEPTED" | "PASSWORD_REJECTED" | other code |
    "NO_SWITCH_ANSWERED")."""
    for device in devices:
        if not ops.tcp(device):
            continue
        try:
            ops.password_login(device)
        except ssh.SshError as error:
            if error.code in NOT_OFFERED:
                continue
            return device.hostname, error.code
        return device.hostname, "ACCEPTED"
    return None, "NO_SWITCH_ANSWERED"


def _move_canary_routes(project, out):
    """v3.1.9 A6 (O6): move the project's canary route records out of the former v2 log directory once.

    Called from run(), so under the runtime instance guard main() holds, after every input check and before the run
    directory exists. A hard link keeps the bytes; an existing target is never overwritten (same bytes: an
    interrupted move is finished; other bytes: both stay and a warning names them); a failed move keeps the old file.
    """
    bringup = project / "99-output-ib_nvl" / "bringup"
    old = bringup / FORMER_RUN_DIRECTORY_NAME / "canary-routes.jsonl"
    new = bringup / RUN_DIRECTORY_NAME / "canary-routes.jsonl"
    if not old.exists():
        return
    try:
        new.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        try:
            os.link(old, new)
        except FileExistsError:
            if new.read_bytes() != old.read_bytes():
                print(f"[CANARY ROUTES] WARN {new} already holds other records; {old} was not moved and nothing was "
                      "overwritten; this run reads only the new file", file=out)
                return
        os.unlink(old)
    except OSError as error:
        print(f"[CANARY ROUTES] WARN cannot move {old} to {new}: {error.strerror}; the old file stays and this run "
              "reads only the new place", file=out)
        return
    print(f"[CANARY ROUTES] moved {old} -> {new}", file=out)


def _run_directory(args, paths, run_id):
    return Path(paths.project) / "99-output-ib_nvl" / "bringup" / RUN_DIRECTORY_NAME / run_id


def run(argv=None, *, out=sys.stderr, password_reader=getpass.getpass, ops_factory=None, sysfs_root=Path("/sys"),
        link_run=None, timings=None, home=None, presented_connector=None, stdout=None, _identity_project=None):
    """The CLI; keyword arguments exist for tests (simulated switches, short probe timings, an owned home, a
    connect_presented stand-in for --pin-unknown-host-keys and the stream --json writes to, sys.stdout when None)."""
    import fleet_ssh as ssh
    try:
        return _run(argv, out=out, password_reader=password_reader, ops_factory=ops_factory,
                    sysfs_root=sysfs_root, link_run=link_run, timings=timings, home=home,
                    presented_connector=presented_connector, stdout=stdout, _identity_project=_identity_project)
    except OSError as error:
        print("ERROR: input file unreadable: " + str(error.filename or "input") + " ("
              + str(error.strerror or "read failed") + ")", file=out)
    except ssh.SshError as error:
        print("ERROR: " + error.code + "; management key or SSH runtime unavailable", file=out)
    except metadata.PackageNotFoundError:
        print(f"ERROR: SDK_UNAVAILABLE; required runtime distribution missing: {sys.prefix}", file=out)
    return EXIT_BAD_INPUT


def _identity_basis_label(device) -> str:
    has_mac = bool(getattr(device, "mac", ""))
    has_sn = bool(getattr(device, "sn", ""))
    if has_mac and has_sn:
        return "hostname+MAC+SN"
    if has_sn:
        return "hostname+SN"
    return "hostname+MAC"


def _pin_unknown_host_keys(args, devices, credentials, *, editor, run_id, connect, out):
    """v3.1.6 U7 (问题文件 §36.3; owner 11-20 P-06 (a)): before the run reads known_hosts, add the host key of
    each selected switch that has no entry at all (a pinned or @-marked address is never touched and never
    connected). The trust basis is the login: the presented key is written only after `hostname` and the eth0
    MAC/SN read over that session match the inventory; --plan only lists it. Returns (rows for
    host-key-pins.json, {hostname: reason} for the summary)."""
    import fleet_ssh as ssh
    import ibsw_device as ib
    import login_path
    pins = ssh.HostPins.load(args.known_hosts)
    rows, review = [], {}
    for device in devices:
        try:
            if pins.keys(device.address):
                continue
        except ssh.SshError:                    # a marker line: never an unknown key
            continue
        basis = _identity_basis_label(device)
        row = dict(hostname=device.hostname, address=device.address, fingerprint=None)
        try:
            session, (key_type, blob, fingerprint) = connect(device, credentials)
            row["fingerprint"] = fingerprint
            with session:
                identity = session.run("hostname; cat /sys/class/net/eth0/address")
                id_items = {"identity": (identity.rc, identity.stdout, identity.stderr)}
                if getattr(device, "sn", ""):
                    platform = session.run("nv show platform")
                    id_items["platform"] = (platform.rc, platform.stdout, platform.stderr)
                ib.check_identity(id_items, device)
        except ssh.SshError as error:
            row.update(state="NOT_PINNED", reason="CONNECT_" + error.code)
        except ib.DeviceError as error:
            row.update(state="NOT_PINNED", reason=error.code)
            if error.code == "DEVICE_IDENTITY_MISMATCH":
                review[device.hostname] = error.code
        else:
            row.update(key_type=key_type, basis=basis)
            if args.upgrade:                    # --upgrade --yes is the authorization
                record = login_path.pin_unknown_host_key(device.address, key_type, blob, fingerprint, editor,
                                                         before_write=lambda: None, hostname=device.hostname,
                                                         run_id=run_id)
                if fingerprint not in ssh.HostPins.load(args.known_hosts).fingerprints(device.address):
                    raise ValueError("pinned host key not read back")
                row.update(state="PINNED", backup=record.backup)
            else:
                row["state"] = "WOULD_PIN"
        verb = {"PINNED": "pinned", "WOULD_PIN": "would pin"}.get(row["state"], "not pinned")
        tail = f"basis={basis}" if row["state"] != "NOT_PINNED" else row["reason"]
        print(f"[HOSTKEY] {verb} {device.hostname} {device.address} {row['fingerprint'] or '-'} {tail}", file=out)
        rows.append(row)
    return rows, review


REFRESH_HINT = ("verify the new fingerprint with the switch through an independent trusted channel; this run upgraded "
                "nothing: run upgrade.py again without --refresh-host-key for the plan or the upgrade")


def _refresh_host_key(device, credentials, *, pins, editor, connect, open_pinned, run_dir, plan, out):
    """v3.1.9 A2b (需求 R-023/U1; 指导 WP-2): refresh only, for the one selected switch whose host key changed. A
    key-only login (no password, no fallback) presents the new key; only after `hostname` and the eth0 MAC read over
    it match the inventory (M4 short name, as U7; D9-2 (a)) does the D3 editor remove that one address from the
    operator's own known_hosts and append the presented key; the pins are then read again from that same file and a
    second key login through them checks the identity again. The record says operator-forced-unverified: the
    fingerprint itself is not checked through an independent channel. Returns the exit code."""
    import fleet_engine
    import fleet_ssh as ssh
    import ibsw_device as ib
    import login_path
    label = f"--refresh-host-key: {device.hostname} {device.address}"
    try:
        old = pins.fingerprints(device.address)
    except ssh.SshError:                    # an @ marker line: refused as before, never edited
        print(f"ERROR: {label} has an @ marker line in {editor.path}; nothing was changed", file=out)
        return EXIT_BAD_INPUT
    if not old:
        print(f"ERROR: {label} has no known_hosts entry; a never-pinned key is registered with "
              "--pin-unknown-host-keys; nothing was changed", file=out)
        return EXIT_BAD_INPUT
    endpoints = {device.address, f"[{device.address}]:22"}
    shared = [names for names in (line.split()[0].decode("ascii", "replace") for line in pins.lines
                                  if len(line.split()) >= 3 and not line.lstrip().startswith((b"#", b"@")))
              if "," in names and endpoints & set(names.split(","))]
    if shared:                              # R-023「只删这个IP的记录，不改主机名记录」: ssh-keygen -R drops whole lines
        print(f"ERROR: {label} shares a known_hosts line with other names ({'; '.join(shared)}); ssh-keygen -R "
              f"would remove that whole line, the host names included: split it so {device.address} has a line of "
              f"its own in {editor.path}, then run again; nothing was changed", file=out)
        return EXIT_BAD_INPUT
    spellings = set()                       # 319-A2b review R-S1: which spellings of this address pin it
    for line in pins.lines:
        fields = line.split()
        if len(fields) >= 3 and not line.lstrip().startswith((b"#", b"@")):
            for spelling in (device.address, f"[{device.address}]:22"):
                try:
                    if ssh.endpoint_matches(fields[0], {spelling}):
                        spellings.add(spelling)
                except (ValueError, UnicodeError):     # an unrelated malformed host field, as HostPins.keys
                    pass
    if spellings == {f"[{device.address}]:22"}:   # ssh-keygen -R <IP> would not remove it (review S2)
        print(f"ERROR: {label} is pinned only by a [{device.address}]:22 line in {editor.path}; ssh-keygen -R "
              f"{device.address} would not remove it: write that line with {device.address} alone (port 22 needs "
              "no brackets), then run again; nothing was changed", file=out)
        return EXIT_BAD_INPUT
    evidence = fleet_engine.Evidence(run_dir)
    print(f"[RUN] evidence: {run_dir.resolve()}", file=out, flush=True)
    evidence.write("plan.json", plan)
    basis = _identity_basis_label(device)
    exp_id = dict(hostname=device.hostname, eth0_mac=device.mac)
    if getattr(device, "sn", ""):
        exp_id["sn"] = device.sn
    record = dict(hostname=device.hostname, address=device.address, known_hosts=str(editor.path),
                  old_fingerprints=sorted(old), key_type=None, new_fingerprint=None,
                  verification="operator-forced-unverified", basis=basis,
                  identity=dict(expected=exp_id, observed=None),
                  result="NOT_REFRESHED", reason=None, hint=REFRESH_HINT)
    edits = []                              # "removed" when D3 is about to remove the old lines, then "appended"
    phase = ["login"]                       # R-S3: "known_hosts" while the file is read or edited, else "login"

    def check(session):
        identity = session.run("hostname; cat /sys/class/net/eth0/address")
        lines = identity.stdout.decode("ascii", "replace").splitlines() + ["", ""]
        obs_dict = dict(hostname=lines[0].strip(), eth0_mac=lines[1].strip().lower())
        id_items = {"identity": (identity.rc, identity.stdout, identity.stderr)}
        if getattr(device, "sn", ""):
            platform = session.run("nv show platform")
            id_items["platform"] = (platform.rc, platform.stdout, platform.stderr)
            from ibsw_upgrade_contract import parse_platform_serial_number
            try:
                obs_dict["sn"] = parse_platform_serial_number(platform.stdout)
            except ValueError:
                obs_dict["sn"] = ""
        record["identity"]["observed"] = obs_dict
        ib.check_identity(id_items, device)

    def retry():                            # after D3 removed the old lines: append, read the pins again, log in again
        editor.append(device.address, record["key_type"], blob)
        edits.append("appended")
        fresh = ssh.HostPins.load(editor.path)
        if fresh.fingerprints(device.address) != {record["new_fingerprint"]}:     # e.g. a hand-written [IP]:22 line
            raise ValueError("another key is still pinned for this address after the reload")
        phase[0] = "login"
        with open_pinned(device, fresh) as again:
            check(again)
        phase[0] = "known_hosts"            # 319-A6P review B2: D3 reads the file back after this login
    try:
        session, (key_type, blob, fingerprint) = connect(device, credentials)
        record.update(key_type=key_type, new_fingerprint=fingerprint)
        with session:
            check(session)
        if fingerprint in old:
            record["result"] = "UNCHANGED"
        else:
            phase[0] = "known_hosts"
            change = login_path.HostKeyChange(device.address, key_type, fingerprint, str(editor.path),
                                              tuple(row[0] for row in editor.fingerprints(device.address)),
                                              "local", None)
            done = login_path.refresh_target_host_key(change, editor, read_device_fingerprint=None, retry=retry,
                                                      operator_forced=True,
                                                      before_remove=lambda: edits.append("removed"))
            record.update(result="REFRESHED", old_fingerprints=list(done.old_fingerprints),
                          verification=done.verification, removed_lines=list(done.lines),
                          previous_file=str(editor.path) + ".old" if done.removal.old_file else None)
    except ssh.SshError as error:
        record["reason"] = "CONNECT_" + error.code
    except ib.DeviceError as error:
        record["reason"] = error.code
    except ValueError as error:             # the D3 editor's own refusals (fixed texts, no device output)
        record.update(reason="KNOWN_HOSTS_EDIT_FAILED", detail=str(error))
    except OSError as error:                # known_hosts read/write, or a login (fleet_ssh passes EMFILE etc. on)
        record.update(reason="KNOWN_HOSTS_OS_ERROR" if phase[0] == "known_hosts" else "CONNECT_OS_ERROR",
                      detail=error.strerror or "")
    record.update(removed="removed" in edits, appended="appended" in edits)
    if record["result"] == "NOT_REFRESHED" and edits:       # the file changed, the check through it did not pass
        record["result"] = "NOT_VERIFIED"
    evidence.write("host-key-refresh.json", record)
    new, where = record["new_fingerprint"] or "-", f"{device.hostname} {device.address}"
    if record["result"] == "REFRESHED":
        print(f"[HOSTKEY] refreshed {where} {','.join(record['old_fingerprints'])} -> {new} "
              f"known_hosts={editor.path} verification={record['verification']} basis={basis}", file=out)
    elif record["result"] == "UNCHANGED":
        print(f"[HOSTKEY] unchanged {where} {new} is already pinned; nothing was written", file=out)
    elif record["result"] == "NOT_VERIFIED":
        state = "the presented key was appended" if record["appended"] else "the presented key was NOT appended"
        print(f"[HOSTKEY] refresh not verified {where} {new} {record['reason']}: {editor.path} was edited: the removal "
              f"of the old lines of {device.address} had started and {state} (ssh-keygen kept the previous file as "
              f"{editor.path}.old); check this switch before any upgrade", file=out)
    else:
        observed = record["identity"]["observed"]
        seen = ("" if observed is None else f" expected={device.hostname}/{device.mac} "
                f"observed={observed['hostname'] or '-'}/{observed['eth0_mac'] or '-'}")
        print(f"[HOSTKEY] not refreshed {where} {new} {record['reason']}{seen}; known_hosts unchanged", file=out)
    if record["result"] in ("REFRESHED", "UNCHANGED"):
        print("[HOSTKEY] " + REFRESH_HINT, file=out)
    print(f"evidence: {run_dir}", file=out)
    return 0 if record["result"] in ("REFRESHED", "UNCHANGED") else 3   # 3: like an incomplete run (exit_code)


def _direct_fd_mode(args):
    """FD supplies credentials, not consent: upgrades still require --yes."""
    if args.password or args.refresh_host_key or args.pin_unknown_host_keys:
        return False
    return (args.push or args.method in (None, "http", "scp")) and (not args.upgrade or (args.yes and not args.plan))


def _read_credentials_pipe(fd, out, *, direct, scp_pull):
    try:
        is_pipe = stat.S_ISFIFO(os.fstat(fd).st_mode)
    except OSError:
        is_pipe = False
    if not is_pipe:
        print("ERROR: credential fd is not an open pipe descriptor", file=out)
        return None

    from tools import credentials_fd
    try:
        required = ("switch_password",) if direct else ()
        optional = ("jump_passwords", "scp_password") if direct else ("jump_passwords",)
        if direct and scp_pull:
            required = ("switch_password", "scp_password")
            optional = ("jump_passwords",)
        values = credentials_fd.read_credentials(fd, required=required, optional=optional)
    except credentials_fd.CredentialsError as error:
        print("ERROR: " + str(error), file=out)
        return None
    if direct:
        return values["switch_password"], values["scp_password"] if scp_pull else None
    print("ERROR: --credentials-fd is held until key-first routing and descriptor custody are verified", file=out)
    return None


def _nvsw_oob_relay_groups(p2p: Path, names: list[str], *, project: Path, csv_path: Path):
    import fleet_distribution as dist
    from tools import device_identity
    from ztp.tools import p2p_standardize
    aliases = device_identity.read_device_aliases(
        project / device_identity.DEVICE_ALIASES_FILENAME,
        allow_missing=True,
        strict_header=True,
    )
    rules_dir = project / "p2p-rules"
    inv_p = rules_dir / "01-inventory.log"
    pm_p = rules_dir / "02-port-mapping.log"
    sp_p = rules_dir / "03-splitter.log"
    resolved = p2p_standardize.resolve_oob_bindings(
        p2p,
        names,
        devices_csv_path=csv_path,
        aliases=aliases,
        inventory_path=inv_p if inv_p.is_file() else None,
        port_map_path=pm_p if pm_p.is_file() else None,
        splitter_path=sp_p if sp_p.is_file() else None,
    )
    groups: dict[str, str] = {}
    unconfirmed: list[str] = []
    for name in names:
        binding = resolved.get(name)
        if binding is not None and binding.relay_group:
            groups[name] = binding.relay_group
        else:
            groups[name] = dist.UNKNOWN_GROUP
            unconfirmed.append(name)
    notes: list[str] = []
    if unconfirmed:
        from tools.hostname_ranges import compress
        notes.append(
            f"{len(unconfirmed)} switch(es) have no confirmed rack+OOB binding; pulling directly from server: "
            + ", ".join(compress(unconfirmed))
        )
    return groups, notes


def _compare_nvl_subset(subset_path: Path, master_path: Path) -> list:
    from types import SimpleNamespace
    from tools import devices_csv
    if os.path.samefile(subset_path.resolve(), master_path.resolve()):
        return []
    cols = ("hostname", "type", "template", "eth0_ip", "eth0_netmask", "eth0_gw", "eth0_mac", "sn", "config_method")
    sub_rows = {r.hostname.casefold(): r for r in devices_csv.read_columns(subset_path, columns=cols, types=("nvl",))}
    mas_rows = {r.hostname.casefold(): r for r in devices_csv.read_columns(master_path, columns=cols, types=("nvl",))}
    diffs = []
    for key in sorted(sub_rows):
        if key not in mas_rows:
            diffs.append(SimpleNamespace(hostname=sub_rows[key].hostname, column="row", subset_value="PRESENT", master_value="MISSING", kind="extra_in_subset"))
        else:
            sr, mr = sub_rows[key], mas_rows[key]
            for c in cols:
                if sr[c] != mr[c]:
                    diffs.append(SimpleNamespace(hostname=sr.hostname, column=c, subset_value=str(sr[c]), master_value=str(mr[c]), kind="value_mismatch"))
    return diffs


def _sanitize_yaml_reason_fragment(raw: object) -> str:
    if not isinstance(raw, str) or not raw.strip():
        return ""
    line = raw.splitlines()[0].strip()
    line = re.sub(r'"[^"]*"', '"<redacted>"', line)

    def _redact_single_quoted(match: re.Match) -> str:
        inner = match.group(1)
        if len(inner) <= 1 or (
            inner.startswith("<")
            and inner.endswith(">")
            and inner[1:-1].replace(" ", "").isalpha()
        ):
            return match.group(0)
        return "'<redacted>'"

    line = re.sub(r"'([^']*)'", _redact_single_quoted, line)
    line = re.sub(r"[\x00-\x1f\x7f]", "", line)
    return line[:160]


def _format_sanitized_yaml_error(error: BaseException, *, global_path: str) -> str:
    """Format a PyYAML error with file + 1-based line/col + problem type, stripping snippets & token literals."""
    fname = Path(global_path).name if global_path else "01-global.yaml"
    mark = getattr(error, "problem_mark", None) or getattr(error, "context_mark", None)
    loc = ""
    if mark is not None and isinstance(getattr(mark, "line", None), int) and isinstance(getattr(mark, "column", None), int):
        loc = f" (line {int(mark.line) + 1}, column {int(mark.column) + 1})"
    elif isinstance(getattr(error, "position", None), int):
        loc = f" (offset {int(error.position)})"

    problem = _sanitize_yaml_reason_fragment(getattr(error, "problem", None) or getattr(error, "reason", None))
    context = _sanitize_yaml_reason_fragment(getattr(error, "context", None))
    parts = [p for p in (problem, context) if p]
    desc = "; ".join(parts) if parts else type(error).__name__
    return f"YAML syntax error in {fname}{loc}: {desc}"


def _emit_json_error(args, stdout, message: str) -> None:
    if getattr(args, "json", False):
        stream = sys.stdout if stdout is None else stdout
        print(json.dumps({"ok": False, "error": message}, ensure_ascii=False, sort_keys=True),
              file=stream, flush=True)


def _run(argv=None, *, out=sys.stderr, password_reader=getpass.getpass, ops_factory=None, sysfs_root=Path("/sys"),
         link_run=None, timings=None, home=None, presented_connector=None, stdout=None, _identity_project=None):
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    try:
        args = parser(out).parse_args(argv)
    except _BadArguments:                   # I-001: already written to `out`
        return EXIT_BAD_INPUT
    method_ignored = args.push and args.method is not None     # U10: --push wins, said after the link line
    args.method = "push" if args.push else args.method or "http"
    problems = _validate(args)
    if problems:
        for problem in problems:
            print("ERROR: " + problem, file=out)
        return EXIT_BAD_INPUT
    family, _ = _resolve_switch_family(args)
    assert family in ("ib", "nvl")
    head_tokens = raw_argv[:raw_argv.index("--")] if "--" in raw_argv else raw_argv
    if family == "nvl" and not any(t == "--relay-fanout" or t.startswith("--relay-fanout=") for t in head_tokens):
        args.relay_fanout = 8
    fd_password = fd_scp_password = None
    if args.credentials_fd is not None:
        replies = _read_credentials_pipe(args.credentials_fd, out, direct=_direct_fd_mode(args),
                                         scp_pull=args.method == "scp" and args.upgrade)
        if replies is None:
            return EXIT_BAD_INPUT
        fd_password, fd_scp_password = replies
    editor = None
    if args.pin_unknown_host_keys:          # U7: only the operator's own file, checked before anything connects
        import pwd
        import login_path
        try:
            editor = login_path.LocalKnownHostsEditor(Path(args.known_hosts), home=Path(
                home if home is not None else pwd.getpwuid(os.getuid()).pw_dir))
        except ValueError:
            print(f"ERROR: --pin-unknown-host-keys needs --known-hosts to be your own ~/.ssh/known_hosts (not a "
                  f"link): {args.known_hosts}", file=out)
            return EXIT_BAD_INPUT
    refresh_editor = None
    if args.refresh_selector is not None:   # R-023 (A2b): the D3 editor's own boundary, before anything connects
        import pwd
        import login_path
        try:
            refresh_editor = login_path.LocalKnownHostsEditor(Path(args.known_hosts), home=Path(
                home if home is not None else pwd.getpwuid(os.getuid()).pw_dir))
        except ValueError:
            print(f"ERROR: --refresh-host-key needs --known-hosts to be your own ~/.ssh/known_hosts (not a link); "
                  f"another file is only read, never edited: {args.known_hosts}", file=out)
            return EXIT_BAD_INPUT
    from dataclasses import replace
    from ibsw_upgrade_contract import load_global_text, normalize_upgrade, plan_input_paths, snapshot_inventory
    import fleet_distribution as dist
    import fleet_engine
    import fleet_link
    import fleet_ssh as ssh
    import ibsw_device as ib
    from tools.device_identity import duplicate_short_names
    from tools.hostname_ranges import SelectorError, select

    selected = _selected(args)
    from project_contract import ActiveProjectPointerError, active_project_dir, yaml
    try:
        if args.project:
            project = Path(args.project).resolve()
        elif _identity_project is not None:
            project = _identity_project
        else:
            pf_cand = _invocation_entry().parent / "project-files"
            if os.path.lexists(pf_cand):
                import project_loader
                project = project_loader.resolve_project_dir(caller_file=_invocation_entry(), http_root=REPOSITORY)
            else:
                project = active_project_dir(REPOSITORY)
    except (ActiveProjectPointerError, ValueError) as error:
        print(f"ERROR: {error}", file=out)
        _emit_json_error(args, stdout, str(error))
        return EXIT_BAD_INPUT
    if project is None:
        msg_no_proj = "no active project; run setup or use --project / --project-dir"
        print(f"ERROR: {msg_no_proj}", file=out)
        _emit_json_error(args, stdout, msg_no_proj)
        return EXIT_BAD_INPUT
    args.project = str(project)
    try:
        eff_av = list(sys.argv) if argv is None else [__file__, *(str(x) for x in argv)]
        head_av = eff_av[1 : eff_av.index("--")] if "--" in eff_av[1:] else eff_av[1:]
        if not any(tok in {"-h", "--help", "--version"} for tok in head_av):
            try:
                from tools import exec_trace as _et
            except Exception:
                import exec_trace as _et  # type: ignore[no-redef]
            global_cand = project / "01-global.yaml"
            global_yaml_ok = True
            if global_cand.is_file():
                try:
                    load_global_text(global_cand.read_text(encoding="utf-8-sig"))
                except Exception:
                    global_yaml_ok = False
            if global_yaml_ok:
                if "unittest" not in sys.modules or _et.resolve_trace_policy(
                    project_dir=project, caller_file=__file__, http_root=REPOSITORY
                ).get("mode") != "off":
                    _et.install_entrypoint_trace(__file__, eff_av, project_dir=project, http_root=REPOSITORY)
            else:
                env_mode = _et._parse_env_trace_mode(os.environ.get("HTTP_TRACE"))
                tdir = project / "99-output-trace"
                eff_mode = env_mode if env_mode is not None else _et._read_trace_mode_file(tdir)
                if eff_mode in {"light", "verbose"}:
                    sess = _et.TraceSession.start(
                        caller_file=__file__,
                        argv=eff_av,
                        trace_dir=tdir,
                        mode=eff_mode,
                        install_process_hooks=True,
                    )
                    _et._ACTIVE_SESSION = sess
                    _et._ACTIVE_SESSION_PID = os.getpid()
    except Exception:
        pass
    run_id = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%SZ") + "_upgrade_" + secrets.token_hex(16)
    subset_name = "nvsw.csv" if family == "nvl" else "ib.csv"
    from tools.inventory_subset import validate_local, output_path
    local = Path.cwd() / subset_name
    use_local = (not args.ib_csv and local.exists() and not local.is_symlink()
                 and local.parent.resolve() != project.resolve())
    csv_path = args.ib_csv or (str(project / subset_name) if (project / subset_name).exists() else None)
    if use_local:
        try:
            validate_local(local, project)
        except (ValueError, OSError, csv.Error) as exc:
            print(f"ERROR: {exc}", file=out)
            return EXIT_BAD_INPUT
    try:
        paths = plan_input_paths(str(ENTRY), cwd=os.getcwd(), run_id=run_id, project=args.project,
                                 csv_path=csv_path, global_path=args.global_path, family=family)
        if use_local:
            paths = replace(paths, csv_path=str(local))
        logs = output_path(Path.cwd(), project, "xdr-upgrade-logs", "99-output-ib_nvl/bringup/xdr-upgrade-logs")
        paths = replace(paths, output_path=str(logs / run_id))
    except ValueError as error:
        reason = ("explicit project input cannot silently use foreign source" if
                  str(error) == "explicit project input cannot silently use foreign source" else "invalid input path")
        print(f"ERROR: {reason}: {csv_path or project}; {args.global_path or project}", file=out)
        return EXIT_BAD_INPUT
    if not args.inventory_checked and (args.ib_csv or (project / subset_name).exists()):
        master_csv = project / "02-devices_config.csv"
        if family == "nvl":
            try:
                mismatches = _compare_nvl_subset(Path(paths.csv_path), master_csv)
            except (OSError, UnicodeError, csv.Error, ValueError, IndexError):
                print(f"ERROR: cannot read or parse inventory comparison inputs: {paths.csv_path}; {master_csv}", file=out)
                return EXIT_BAD_INPUT
            for item in mismatches:
                print(f"INVENTORY MISMATCH: {item.hostname}; {item.column}; nvsw.csv={item.subset_value}; "
                      f"02={item.master_value}; {item.kind}", file=out)
            if mismatches:
                return EXIT_BAD_INPUT
        else:
            from tools.inventory_subset import compare
            try:
                mismatches = compare(paths.csv_path, master_csv)
            except (OSError, UnicodeError, csv.Error, IndexError):
                # M4's reader owns no CLI; malformed encoding/CSV rows are input
                # errors at this boundary, not device or engine exceptions.
                print(f"ERROR: cannot read or parse inventory comparison inputs: {paths.csv_path}; {master_csv}", file=out)
                return EXIT_BAD_INPUT
            for item in mismatches:
                print(f"INVENTORY MISMATCH: {item.hostname}; {item.column}; ib.csv={item.subset_value}; "
                      f"02={item.master_value}; {item.kind}", file=out)
            if mismatches:
                return EXIT_BAD_INPUT
    try:
        csv_text = Path(paths.csv_path).read_text(encoding="utf-8-sig")
        global_text = Path(paths.global_path).read_text(encoding="utf-8-sig")
        inventory = snapshot_inventory(csv_text, global_text, family=family)
        # I-007 rule 5 (H10a-O8 (a)): short names are unique over every IB/NVL row, checked before any selection
        clashes = duplicate_short_names([device.hostname for device in inventory.devices + inventory.blocked_devices])
        snapshot = inventory
        if not clashes and args.device_selector is not None:
            # R-003 (WP-8): one selection over the usable and the input-blocked rows together (an item that names
            # only a blocked row is matched), split back by host name; the pinned contract is not used here
            chosen = set(select(args.device_selector,
                                [device.hostname for device in inventory.devices + inventory.blocked_devices]))
            snapshot = replace(inventory, devices=tuple(item for item in inventory.devices if item.hostname in chosen),
                               blocked_devices=tuple(item for item in inventory.blocked_devices
                                                     if item.hostname in chosen))
        document = load_global_text(global_text)
    except SelectorError as error:          # a ValueError: caught first, so its own reason is printed
        msg = f"{error} (inventory {paths.csv_path})"
        print(f"ERROR: {msg}", file=out)
        _emit_json_error(args, stdout, msg)
        return EXIT_BAD_INPUT
    except yaml.YAMLError as error:
        safe_detail = _format_sanitized_yaml_error(error, global_path=paths.global_path)
        msg = f"invalid project inputs: {paths.csv_path}; {paths.global_path}: {safe_detail}"
        print(f"ERROR: {msg}", file=out)
        _emit_json_error(args, stdout, msg)
        return EXIT_BAD_INPUT
    except (ValueError, UnicodeError) as error:
        msg = f"invalid project inputs: {paths.csv_path}; {paths.global_path}"
        detail = "invalid UTF-8 encoding" if isinstance(error, UnicodeError) else str(error)
        print(f"ERROR: {msg}", file=out)
        _emit_json_error(args, stdout, f"{msg}: {detail}")
        return EXIT_BAD_INPUT
    if clashes:
        msg = "duplicate short host names: " + "; ".join(f"{key}: {', '.join(names)}"
                                                         for key, names in clashes.items())
        print("ERROR: " + msg, file=out)
        _emit_json_error(args, stdout, msg)
        return EXIT_BAD_INPUT
    endpoints, listed = [], False
    policy_document = document
    if args.method in ("http", "push"):     # push: the same server addresses decide the link
        try:
            endpoints, listed = _http_endpoints(document)
        except ValueError as error:
            msg = f"invalid HTTP service configuration ({paths.global_path}): {error}"
            print(f"ERROR: {msg}", file=out)
            _emit_json_error(args, stdout, msg)
            return EXIT_BAD_INPUT
        if listed and args.method == "http":   # the v1 policy reader takes one address: build URLs with the first
            policy_document = copy.deepcopy(document)
            policy_document["common"]["mgmt"]["http"]["address"] = endpoints[0].host
    try:
        policy = normalize_upgrade(policy_document, selected=selected, method="local" if args.method == "push" else
                                   args.method, package_dir=args.package_dir, family=family)
    except ValueError as error:
        msg = f"invalid upgrade configuration ({paths.global_path}): {error}"
        print(f"ERROR: {msg}", file=out)
        _emit_json_error(args, stdout, msg)
        return EXIT_BAD_INPUT
    devices = list(snapshot.devices)
    names = [device.hostname for device in devices]
    target = None
    if args.refresh_selector is not None:   # R-023: exactly one switch of this run's selection (usable rows)
        try:
            chosen = select(args.refresh_selector, names)
        except SelectorError as error:
            print(f"ERROR: {error} among the switches this run selects; correct form: --refresh-host-key HOST, one "
                  "selected IB switch", file=out)
            return EXIT_BAD_INPUT
        if len(chosen) != 1:
            print(f"ERROR: --refresh-host-key names {len(chosen)} switches ({', '.join(chosen)}); one switch per run; "
                  "correct form: --refresh-host-key HOST", file=out)
            return EXIT_BAD_INPUT
        target = devices[names.index(chosen[0])]

    has_ip_cmd = link_run is not None or shutil.which("ip") is not None
    kwargs = {} if link_run is None else {"run": link_run}
    addresses = [device.address for device in devices]
    services, service_issues, origins = {}, {}, {}
    if args.method == "http":               # each switch: the HTTP address on its own network, or fail closed
        if has_ip_cmd:
            services = fleet_link.resolve_services(addresses, [endpoint.host for endpoint in endpoints], **kwargs)
            origin_of = {endpoint.host: endpoint.origin for endpoint in endpoints}
            for device in devices:
                service = services[device.address]
                if service.address:
                    origins[device.hostname] = origin_of[service.address]
                else:
                    service_issues[device.hostname] = (
                        f"{service.reason}: {device.hostname} egress {service.device or '-'}"
                        + (f" ({', '.join(service.candidates)})" if service.candidates else ""))
        elif args.upgrade:
            for device in devices:
                services[device.address] = fleet_link.Service(device.address, reason=fleet_link.NO_ROUTE)
                service_issues[device.hostname] = f"{fleet_link.NO_ROUTE}: {device.hostname} egress -"
        elif len(endpoints) == 1:
            for device in devices:
                origins[device.hostname] = endpoints[0].origin
        decision = (
            fleet_link.detect(addresses, [endpoint.host for endpoint in endpoints], sysfs_root=sysfs_root,
                              override=args.server_link, services=services, **kwargs)
            if has_ip_cmd or args.server_link is not None
            else fleet_link.decide(None, source="unknown")
        )
    elif args.method == "push":
        decision = (
            fleet_link.detect(addresses, [endpoint.host for endpoint in endpoints], sysfs_root=sysfs_root,
                              override=args.server_link, **kwargs)
            if has_ip_cmd or args.server_link is not None
            else fleet_link.decide(None, source="unknown")
        )
    else:
        decision = (
            fleet_link.detect(addresses, str(args.mgmt_server), sysfs_root=sysfs_root,
                              override=args.server_link, **kwargs)
            if has_ip_cmd or args.server_link is not None
            else fleet_link.decide(None, source="unknown")
        )
    print(decision.line(), file=out)
    if method_ignored:
        print("--method ignored with --push", file=out)
    for warning in decision.warnings:
        print("[LINK] WARN " + warning, file=out)
    if args.method == "http":
        if not has_ip_cmd and not args.upgrade:
            configured_hosts = ", ".join(endpoint.host for endpoint in endpoints)
            print(f"[HTTP] local route probe skipped (ip unavailable); configured HTTP {configured_hosts}", file=out)
        else:
            uses = {}
            for device in devices:
                service = services[device.address]
                if service.address:
                    key = (service.device, service.address)
                    uses[key] = uses.get(key, 0) + 1
            listing = " · ".join(f"{egress} {address} {count} switch(es)"
                                 for (egress, address), count in sorted(uses.items()))
            print("[HTTP] " + (listing or "no switch has an HTTP address on its network"), file=out)
            for hostname, reason in service_issues.items():
                print(f"[HTTP] WARN {reason}; this switch fails closed and nothing is written to it", file=out)

    p2p = Path(args.p2p) if args.p2p else Path(paths.project or ENTRY.parent) / "p2p.xlsx"
    if p2p.is_file():
        if family == "nvl" and p2p.suffix.casefold() == ".xlsx":
            try:
                groups, notes = _nvsw_oob_relay_groups(p2p, names, project=Path(args.project), csv_path=Path(paths.csv_path))
            except Exception:
                print(f"ERROR: invalid P2P input: {p2p}", file=out)
                return EXIT_BAD_INPUT
        else:
            setup = dist._p2p_module()
            try:
                groups, notes = dist.oob_groups(p2p, names, module=setup, project=project)
            except (setup.SetupError, setup.ET.ParseError, csv.Error, setup.zipfile.BadZipFile):
                print(f"ERROR: invalid P2P input: {p2p}", file=out)
                return EXIT_BAD_INPUT
    elif args.p2p:
        print(f"ERROR: P2P input unreadable: {p2p}", file=out)
        return EXIT_BAD_INPUT
    else:
        msg = (f"no P2P file ({p2p}); switches pull directly from server"
               if family == "nvl" else f"no P2P file ({p2p}); every switch relays from any holder")
        groups, notes = {name: dist.UNKNOWN_GROUP for name in names}, [msg]
    for note in notes:
        print("[GROUPS] WARN " + note, file=out)
    sizes = {}
    for name, group in groups.items():
        sizes[group] = sizes.get(group, 0) + 1
    print("[GROUPS] " + " · ".join(f"{group} {count}" for group, count in sorted(sizes.items())), file=out)

    private, public = _key_pair(args)
    if private is None:
        print("ERROR: no management key pair (~/.ssh/id_ed25519 or id_rsa with .pub, or --identity)", file=out)
        return EXIT_BAD_INPUT
    locked_inputs = [fleet_engine.LockedFile.read("private key", private),
                     fleet_engine.LockedFile.read("management public key", public)]
    locked_inputs += _runtime_locked_files(fleet_engine.LockedFile, out)
    try:
        key, key_fingerprint = ssh.load_private_key(private, public)
    except ssh.SshError as error:
        print(f"ERROR: {error.code}; management key or SSH runtime unavailable: {private}; {public}", file=out)
        return EXIT_BAD_INPUT
    except (ValueError, UnicodeError):
        print(f"ERROR: KEY_INVALID; invalid management key pair: {private}; {public}", file=out)
        return EXIT_BAD_INPUT
    password = fd_password
    if fd_password is None and args.password:
        password = _ask("Switch password: ", password_reader)
    scp_server = None
    if args.method == "scp":
        scp_password = fd_scp_password
        server_watch = fleet_engine.LockedFile.read("scp known hosts", args.scp_known_hosts)
        try:
            server_pins = ssh.HostPins.load(args.scp_known_hosts)
            keys = server_pins.known_hosts_text(args.mgmt_server, args.mgmt_port)
        except ValueError:
            print(f"ERROR: invalid scp known_hosts: {args.scp_known_hosts}", file=out)
            return EXIT_BAD_INPUT
        if not keys:
            print(f"ERROR: --scp-known-hosts has no entry for the ztp-server; no trust on first use: "
                  f"{args.scp_known_hosts}", file=out)
            return EXIT_BAD_INPUT
        scp_server = ib.ScpServer(args.mgmt_server, args.mgmt_user, args.mgmt_port, keys, scp_password)
    credentials = ssh.Credentials(args.user, key, key_fingerprint, password)
    pin_rows, pin_review = None, {}
    if editor is not None:                  # U7: before the snapshot below, so the run uses the new entries
        pin_credentials = credentials
        if args.upgrade and args.credentials_fd is None and password is None:
            class PresentedLogin:
                user, key, key_fingerprint = credentials.user, credentials.key, credentials.key_fingerprint

                @property
                def password(self):
                    # connect_presented reads this only after explicit key rejection, on the same transport.
                    nonlocal password
                    if password is None:
                        password = _ask("Switch password: ", password_reader)
                    return password

            pin_credentials = PresentedLogin()
        try:
            pin_rows, pin_review = _pin_unknown_host_keys(
                args, devices, pin_credentials, editor=editor, run_id=run_id, out=out,
                connect=presented_connector or (lambda dev, creds: ssh.connect_presented(dev.address, creds, method="any")))
        except ValueError:
            print(f"ERROR: invalid known_hosts: {args.known_hosts}", file=out)
            return EXIT_BAD_INPUT
        credentials = ssh.Credentials(args.user, key, key_fingerprint, password)
    watched_inputs = [fleet_engine.LockedFile.read("known hosts", args.known_hosts)]
    if args.method == "scp":
        watched_inputs.append(server_watch)
    try:
        pins = ssh.HostPins.load(args.known_hosts)
    except ValueError:
        print(f"ERROR: invalid known_hosts: {args.known_hosts}", file=out)
        return EXIT_BAD_INPUT
    lazy_upgrade = args.upgrade and fd_password is None and password is None
    if lazy_upgrade:
        credentials = _InteractiveCredentials(credentials)
    ops_arguments = dict(pins=pins, credentials=credentials, policy=policy, selected=selected,
                         run_id=run_id, switch_dir=args.local_dir, force_health=args.force,
                         management_line=Path(public).read_bytes().splitlines()[0] + b"\n",
                         method=args.method, scp_server=scp_server,
                         **({"http_origins": origins, "http_base": endpoints[0].origin}
                            if endpoints and args.method == "http" else {}))
    make_ops = ops_factory or ib.LiveOps
    if target is not None:                  # R-023 (A2b): refresh only; no password, no engine, no upgrade
        return _refresh_host_key(
            target, credentials, pins=pins, editor=refresh_editor, out=out, run_dir=_run_directory(args, paths, run_id),
            connect=presented_connector or (lambda device, creds: ssh.connect_presented(device.address, creds,
                                                                                         method="key")),
            open_pinned=lambda device, fresh: make_ops(**dict(ops_arguments, pins=fresh))._open(device, "key"),
            plan=dict(version=VERSION, run_id=run_id, argv=list(argv if argv is not None else sys.argv[1:]),
                      mode="refresh-host-key", inputs={"csv": paths.csv_path, "global": paths.global_path},
                      devices=[target.__dict__], key_fingerprint=key_fingerprint))
    ops = make_ops(**ops_arguments)
    password_check = None
    prompt_error = None
    if lazy_upgrade:
        prompt_turn = threading.Condition()
        # The key/facts probes remain concurrent. Only the first password challenge observes
        # selection order: earlier completed (including keyed/at-target) devices need no trial.
        outstanding = dict.fromkeys(d.hostname for d in devices if d.hostname not in pin_review)
        def check_done(device):
            with prompt_turn:
                outstanding.pop(device.hostname, None)
                prompt_turn.notify_all()

        def require_password(device):
            nonlocal password_check, prompt_error
            with prompt_turn:
                prompt_turn.wait_for(lambda: password_check is not None or device.hostname not in outstanding
                                     or next(iter(outstanding)) == device.hostname)
                if password_check is not None:
                    if password_check["result"] == "PASSWORD_REJECTED":
                        raise ssh.SshError("PASSWORD_REJECTED")
                    return
                try:
                    for attempt in range(1, PASSWORD_ATTEMPTS + 1):
                        credentials.password = _ask("Switch password: ", password_reader)
                        host, verdict = _check_password(ops, [device], ssh)
                        if verdict != "PASSWORD_REJECTED":
                            if args.method == "scp":
                                ops.scp_server = ib.ScpServer(args.mgmt_server, args.mgmt_user, args.mgmt_port, keys,
                                                        _ask("Password for the ztp-server scp account: ", password_reader))
                            password_check = dict(host=host, result=verdict, attempts=attempt)
                            prompt_turn.notify_all()
                            print(f"[AUTH] {host}: switch password check {verdict} (read-only)", file=out)
                            return
                        print(f"[AUTH] {host} rejected the switch password; nothing was changed." +
                              (f" Attempt {attempt + 1}/{PASSWORD_ATTEMPTS}" if attempt < PASSWORD_ATTEMPTS else ""), file=out)
                except SystemExit as exc:  # worker cannot propagate an absent terminal to the calling CLI
                    prompt_error = exc
                credentials.password = None
                password_check = dict(host=device.hostname, result="PASSWORD_REJECTED", attempts=attempt)
                prompt_turn.notify_all()
                raise ssh.SshError("PASSWORD_REJECTED")
        ops.require_interactive_password = require_password
        ops.interactive_precheck_done = check_done
    if args.upgrade and fd_password is None and password is not None:
        if args.method == "scp":
            ops_arguments["scp_server"] = ib.ScpServer(args.mgmt_server, args.mgmt_user, args.mgmt_port, keys,
                                                       _ask("Password for the ztp-server scp account: ", password_reader))
        ops = make_ops(**ops_arguments)
    # The explicit FD path goes through LiveOps._connect in the real precheck:
    # public key first; a single password attempt only on AUTH_REJECTED. The
    # engine already holds on PASSWORD_REJECTED, closes with 2, and writes the
    # normal report. Keep the interactive path's existing preflight untouched.
    if password is not None and fd_password is None:
        for attempt in range(1, PASSWORD_ATTEMPTS + 1):
            host, verdict = _check_password(ops, devices, ssh)
            password_check = dict(host=host, result=verdict, attempts=attempt)
            if verdict != "PASSWORD_REJECTED":
                break
            if attempt == PASSWORD_ATTEMPTS:
                print(f"[AUTH] {host} rejected the switch password {attempt} times; nothing was changed.", file=out)
                return EXIT_BAD_INPUT
            print(f"[AUTH] {host} rejected the switch password before any write; nothing was changed. "
                  f"Attempt {attempt + 1}/{PASSWORD_ATTEMPTS}", file=out)
            credentials = ssh.Credentials(args.user, key, key_fingerprint, _ask("Switch password: ", password_reader))
            ops_arguments["credentials"] = credentials
            ops = make_ops(**ops_arguments)
        if verdict == "ACCEPTED":
            print(f"[AUTH] switch password accepted by {host} (password-only login, nothing written)", file=out)
        elif verdict == "NO_SWITCH_ANSWERED":
            print("[AUTH] no selected switch answered on TCP/22; the password was not checked "
                  "(the precheck reports the unreachable switches)", file=out)
        else:
            print(f"[AUTH] the password check on {host} was inconclusive ({verdict}); continuing, and a switch "
                  "that rejects the password holds the prechecks", file=out)
    _move_canary_routes(Path(args.project), out)
    run_dir = _run_directory(args, paths, run_id)
    evidence = fleet_engine.Evidence(run_dir)
    print(f"[RUN] evidence: {run_dir.resolve()}", file=out, flush=True)
    plan_record = dict(
        version=VERSION, run_id=run_id, argv=list(argv if argv is not None else sys.argv[1:]),
        mode="upgrade" if args.upgrade else "plan", selected=list(selected), method=args.method,
        inputs={"csv": paths.csv_path, "global": paths.global_path,
                "csv_sha256": hashlib.sha256(csv_text.encode()).hexdigest(),
                "global_sha256": hashlib.sha256(global_text.encode()).hexdigest()},
        devices=[device.__dict__ for device in devices],
        blocked_inputs=[dict(hostname=item.hostname, reasons=list(item.reasons)) for item in snapshot.blocked_devices],
        link=dict(line=decision.line(), speed_mbps=decision.speed_mbps, source=decision.source, mode=decision.mode,
                  warnings=list(decision.warnings), layers=[layer.__dict__ for layer in decision.layers]),
        groups=groups, key_fingerprint=key_fingerprint, password_check=password_check,
        http=dict(configured=[endpoint.host for endpoint in endpoints], listed=listed,
                  switches={device.hostname: dict(address=services[device.address].address,
                                                  egress=services[device.address].device,
                                                  src=services[device.address].src,
                                                  reason=services[device.address].reason)
                            for device in devices} if services else {}))
    evidence.write("plan.json", plan_record)
    if pin_rows is not None:
        evidence.write("host-key-pins.json", pin_rows)
    options = fleet_engine.Options(
        run_id=run_id, selected=selected, upgrade=bool(args.upgrade),
        link=decision, groups=groups, skip_canary=args.skip_canary, check_workers=args.check_workers,
        upgrade_workers=args.upgrade_workers, in_flight=args.in_flight, probe_workers=args.probe_workers,
        relay_fanout=args.relay_fanout, relay_transfers=args.relay_transfers, method=args.method,
        progress_seconds=args.progress_seconds, password_given=password is not None,
        **({"timings": timings} if timings is not None else {}))
    family_adapter = (ib.NvswFamily(policy, push=args.method == "push") if family == "nvl"
                      else ib.IbFamily(policy, push=args.method == "push"))
    engine_cls = ib.NvswEngine if family == "nvl" else ib.IbEngine
    engine = engine_cls(devices, family_adapter, ops, options, evidence,
                        out=out,
                        blocked_inputs=snapshot.blocked_devices, service_issues=service_issues,
                        locked_inputs=locked_inputs, watched_inputs=watched_inputs, review_inputs=pin_review,
            packages_ready=ops.bind_available_packages, routes_path=run_dir.parent / 'canary-routes.jsonl',
            former_roots=(run_dir.parent.parent / FORMER_RUN_DIRECTORY_NAME,))   # G9 recheck across the A6 rename
    interrupts = []

    def on_interrupt(_signum, _frame):
        interrupts.append(1)
        if len(interrupts) == 1:
            engine.request_stop()
        else:
            raise KeyboardInterrupt
    previous = signal.signal(signal.SIGINT, on_interrupt) if threading_main() else None
    try:
        report = engine.run(plan_only=not args.upgrade)
    finally:
        if previous is not None:
            signal.signal(signal.SIGINT, previous)
    if lazy_upgrade and password_check is not None:
        plan_record["password_check"] = password_check
        evidence.write("plan.json", plan_record)
    if prompt_error is not None:
        raise prompt_error
    print(fleet_engine.render_summary(report, management_key=str(public), user=args.user), file=out)
    unknown = sum(1 for row in report["devices"] if row["reason"] == "HOST_KEY_UNKNOWN")
    if unknown:                             # U7 (问题文件 :2366): the one line added to the summary
        print(f"{unknown} switch(es) HOST_KEY_UNKNOWN: --pin-unknown-host-keys pins them after the hostname and "
              "eth0 MAC check", file=out)
    print(f"evidence: {run_dir}", file=out)
    if args.json:                           # A6P G3: the same text as run-report.json, nothing else on stdout
        print(json.dumps(report, indent=2, sort_keys=True, default=str), file=sys.stdout if stdout is None else stdout,
              flush=True)
    code = fleet_engine.exit_code(report)
    if code == 3 and fd_scp_password is not None and any(
            row["reason"] == "DISTRIBUTION_SOURCE_AUTH_FAILED" for row in report["devices"]):
        return EXIT_BAD_INPUT  # supplied package-server password refused; keep the normal report
    return code


def threading_main():
    import threading
    return threading.current_thread() is threading.main_thread()


def main():
    argv = sys.argv[1:]
    fd_direct = False
    fd_active_project = None
    for argument in argv:
        if argument == "--":
            break
        if argument == "--credentials-fd" or argument.startswith("--credentials-fd="):
            args = parser().parse_args(argv)
            if not _direct_fd_mode(args):
                print("ERROR: --credentials-fd CLI is held until inherited descriptor custody is verified",
                      file=sys.stderr)
                return EXIT_BAD_INPUT
            # Close-on-exec by default. A qualified handoff explicitly names this pipe alone.
            try:
                if not stat.S_ISFIFO(os.fstat(args.credentials_fd).st_mode):
                    raise ValueError
                os.set_inheritable(args.credentials_fd, False)
            except (OSError, ValueError):
                print("ERROR: credential fd is not an open pipe descriptor", file=sys.stderr)
                return EXIT_BAD_INPUT
            fd_direct = True
            break
    import operator_identity
    # I-006 (v3.1.2 WP-10): before the runtime guard or any prompt, root re-runs as the operator (the owner of
    # the project directory); another account's run is refused.  No project (no --project, no pointer): unchanged.
    if not operator_identity.skips_identity(argv):
        parsed_pre = parser().parse_args(argv)
        project = parsed_pre.project_dir or parsed_pre.project
        if project is None:
            from project_pointer import ActiveProjectPointerError, active_project_dir
            try:
                pf_cand = _invocation_entry().parent / "project-files"
                if os.path.lexists(pf_cand):
                    import project_loader
                    project = project_loader.resolve_project_dir(caller_file=_invocation_entry(), http_root=REPOSITORY)
                else:
                    project = active_project_dir(REPOSITORY)
            except (ActiveProjectPointerError, ValueError) as error:
                print(f"ERROR: {error}", file=sys.stderr)
                return EXIT_BAD_INPUT
            if fd_direct:
                if project is None:
                    print("ERROR: no active project; run setup or use --project / --project-dir", file=sys.stderr)
                    return EXIT_BAD_INPUT
                fd_active_project = project  # Run against the project whose operator is checked below.
        if project is not None:
            identity = operator_identity.resolve_operator(project)
            if identity.refusal is not None:
                print("ERROR: " + identity.refusal, file=sys.stderr)
                return EXIT_BAD_INPUT
            child_argv = (
                ["--device-type", "nvl", *argv]
                if _launched_via_nvlink() and not any(a == "--device-type" or a.startswith("--device-type=") for a in argv)
                else argv
            )
            if operator_identity.needs_reexec(identity):
                if fd_direct:
                    bootstrap = _fd_operator_bootstrap() if identity.operator is not None else None
                    if bootstrap is None or identity.action != "represent" or identity.operator.uid == 0:
                        print("ERROR: start the FD operation as the project operator; no descriptor sent across identity",
                              file=sys.stderr)
                        return EXIT_BAD_INPUT
                    bound = ["--project", str(fd_active_project), *child_argv] if fd_active_project is not None else child_argv
                    try:
                        return operator_identity.run_as_operator(identity.operator, ENTRY, bound,
                                                                 interpreter=(bootstrap, "-I", "-B"),
                                                                 pass_fds=(args.credentials_fd,))
                    except OSError:
                        print("ERROR: unable to start the project operator's credential entry", file=sys.stderr)
                        return EXIT_BAD_INPUT
                    finally:
                        os.close(args.credentials_fd)
                operator_identity.exec_as_operator(identity.operator, ENTRY, child_argv)
            if fd_direct and identity.action != "self":
                # A root-parent marker suppresses a second switch; it is not proof we are the operator.
                print("ERROR: start the FD operation as the project operator", file=sys.stderr)
                return EXIT_BAD_INPUT
            print(identity.banner, file=sys.stderr)
    if fd_direct:
        if _runtime_problems(metadata.version):
            child_argv = (
                ["--device-type", "nvl", *argv]
                if _launched_via_nvlink() and not any(a == "--device-type" or a.startswith("--device-type=") for a in argv)
                else argv
            )
            bound = ["--project", str(fd_active_project), *child_argv] if fd_active_project is not None else child_argv
            return _run_fd_in_operator_venv(bound, args.credentials_fd)
    elif _reexec_in_runtime_venv(argv) == "NO_CANDIDATE":
        return EXIT_BAD_INPUT
    if tuple(sys.argv[1:]) in (("--version",), ("--help",), ("-h",)):
        return run()
    guard = importlib.import_module("ib_bringup_runtime_guard")
    try:
        with guard._runtime_instance_guard():
            if fd_active_project is not None:
                return run(_identity_project=fd_active_project)
            return run()
    except guard._InstanceGuardError as error:
        print(f"ERROR [{error.code}] {error}", file=sys.stderr)
        return EXIT_BUSY if error.code == "ALREADY_RUNNING" else EXIT_BAD_INPUT


if __name__ == "__main__":
    sys.exit(main())
