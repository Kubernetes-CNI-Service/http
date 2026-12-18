"""Operator identity on the management server: who owns the project, who may run, how root re-runs as them (I-006).

The operator is the owner of the project directory (I-006 design §4.2; v3.1.2 O7 ①).  Compute it once at
the entry point and pass it down (coding rule 2).  Library module: no command line.  Callers put
<tree>/tools on sys.path and import it as operator_identity; the top level imports only the standard library.

skips_identity(argv) -> bool
  True when argv holds -h, --help or --version: the caller runs unchanged, no identity step.

active_project(http_root) -> Path | None
  project_contract.active_project_dir(http_root), imported inside the call (http dev 2026-11-08: the
  diagnostics collector must start without PyYAML).  None: no DAY0-Prepare/activate-project pointer.  An
  invalid pointer raises project_contract.ActiveProjectPointerError (a ValueError); never treat it as None.
  A failed import raises ImportError unchanged, so a caller may fall back to its old default.

resolve_operator(project_dir, *, euid, environ, getpwuid, getpwnam, stat) -> Resolution
  Pure rule; every input defaults to the live process.  project_dir None: action "plain" (no project, no
  check).  A project_dir that does not exist yet is a new project (O11 ④): its operator is the sudo invoker,
  else the current user.  Otherwise the owner of project_dir (stat follows links) is the operator, and:
    current user          project of U                      project of root
    U                     "self" (runs as U)                "refuse"
    root via sudo by U    "represent" (root acts for U)     "self" (root)
    root, no sudo         "represent"                       "self" (root)
    V                     "refuse"                          "refuse"
    root via sudo by V    "refuse" (O7 ②)                   "self" (root)
  SUDO_USER/SUDO_UID count only when euid is 0; the invoker must exist in passwd with the same uid and not
  be root, otherwise "refuse" (owner 2026-10-27 scheme item 1; O7 ④).  A project owner missing from passwd
  is refused too.  Home and group come from passwd (pw_dir, pw_gid), never from HOME.

Resolution(action, operator, banner, refusal)
  action: "plain" | "self" | "represent" | "refuse".  operator: Operator(name, uid, gid, home) or None
  ("plain", or a refused project whose owner has no passwd entry).  banner: one identity line for the
  caller to print.  refusal: None, or the message (owner, current user, the ways out) for a non-zero exit.

needs_reexec(resolution, environ) -> bool
  An operator tool (upgrade, cron.sh; D1 initial-setup) re-runs as the operator when action is
  "represent" (euid 0, operator not root) and ROOT_PARENT_MARKER is absent.

reexec_command(operator, script, args, *, environ, keep, interpreter, root_parent, env_fds) -> argv
  runuser -u <name> -- env -i PATH= LANG= LC_ALL= TERM= (except names carried through env_fds)
  HOME=<pw_dir> USER=<name> LOGNAME=<name> [HTTP_ZTP_ROOT_PARENT=1] <interpreter or sys.executable>
  <absolute script> <args>. Caller keep values travel only through owned sealed pipes and a fixed
  Python bootstrap, never argv. The pure constructor requires env_fds for a nonempty payload.
  keep may not name ROOT_PARENT_MARKER.

exec_as_operator(..., inherit_fds) -> does not return: marks inherit_fds inheritable, flushes stdout and
  stderr, os.execvp; the exit code is the operator run's.  No marker: no root parent stays behind.
run_as_operator(..., pass_fds) -> int: root parent form (D1, H4).  Starts the command with the marker and
  pass_fds, forwards SIGINT and SIGTERM to it, waits, restores the handlers and returns its exit code
  (128 + n when signal n killed it).  Call it from the main thread.

ROOT_PARENT_MARKER = "HTTP_ZTP_ROOT_PARENT", value "1" (已定 2): only "a root parent started this process".
  The wait form sets it; the worker and 12-ztp-monitor set it for cron.sh (WP-11); H4 and L1 reuse it.  A
  process that sees it never re-runs.  It is inherited by every descendant.
"""
from __future__ import annotations

import json
import os
import pwd
import signal
import subprocess
import sys
from typing import Iterable, Mapping, NamedTuple, Sequence

ROOT_PARENT_MARKER = "HTTP_ZTP_ROOT_PARENT"
ROOT_PARENT_MARKER_VALUE = "1"
IDENTITY_SKIP_ARGUMENTS = frozenset({"-h", "--help", "--version"})
REEXEC_ENV_WHITELIST = ("PATH", "LANG", "LC_ALL", "TERM")

_ENVIRONMENT_BOOTSTRAP = '''import json,os,sys
readers=[]
try:
    readers=json.loads(sys.argv[1])
    names=json.loads(sys.argv[2])
    chunks=[]
    for descriptor in list(readers):
        try:
            while True:
                chunk=os.read(descriptor,65536)
                if not chunk:
                    break
                chunks.append(chunk)
        finally:
            os.close(descriptor)
            readers.remove(descriptor)
    values=json.loads(b''.join(chunks).decode('ascii'))
    if type(values) is not dict or set(values)!=set(names):
        raise ValueError('invalid environment payload')
    for name,value in values.items():
        if name in ('HOME','USER','LOGNAME','HTTP_ZTP_ROOT_PARENT') or type(value) is not str:
            raise ValueError('invalid environment field')
        os.environ[name]=value
    os.execvpe(sys.argv[3],sys.argv[3:],os.environ)
except Exception:
    sys.stderr.write('operator environment transport failed\\n')
    raise SystemExit(2) from None
finally:
    for descriptor in readers:
        try:
            os.close(descriptor)
        except OSError:
            pass
'''


class Operator(NamedTuple):
    name: str
    uid: int
    gid: int
    home: str


class Resolution(NamedTuple):
    action: str
    operator: Operator | None
    banner: str
    refusal: str | None


def skips_identity(argv: Iterable[str]) -> bool:
    return any(argument in IDENTITY_SKIP_ARGUMENTS for argument in argv)


def active_project(http_root):
    from project_contract import active_project_dir

    return active_project_dir(http_root)


def resolve_operator(project_dir, *, euid=None, environ=None, getpwuid=None, getpwnam=None,
                     stat=None) -> Resolution:
    euid = os.geteuid() if euid is None else euid
    environ = os.environ if environ is None else environ
    getpwuid = pwd.getpwuid if getpwuid is None else getpwuid
    getpwnam = pwd.getpwnam if getpwnam is None else getpwnam
    stat = os.stat if stat is None else stat

    # Who is running: the first column of the design §4.2 table.
    invoker = problem = None
    if euid != 0:
        try:
            current = getpwuid(euid).pw_name
        except KeyError:
            current = f"uid {euid}"
    elif "SUDO_USER" not in environ:
        current = "root（由 root 父进程启动）" if ROOT_PARENT_MARKER in environ else "root 直接运行"
    else:
        sudo_user, sudo_uid = environ["SUDO_USER"], environ.get("SUDO_UID")
        current = f"root 经 sudo（发起人 {sudo_user}）"
        try:
            entry = getpwnam(sudo_user)
        except KeyError:
            problem = f"SUDO_USER={sudo_user} 在 passwd 里查不到"
        else:
            if entry.pw_uid == 0:
                problem = f"SUDO_USER={sudo_user} 是 root"
            elif sudo_uid != str(entry.pw_uid):
                problem = f"SUDO_UID={sudo_uid} 与 passwd 里 {sudo_user} 的 uid {entry.pw_uid} 不一致"
            else:
                invoker = Operator(entry.pw_name, entry.pw_uid, entry.pw_gid, entry.pw_dir)
    # Full-width punctuation takes no space before the arrow (design §4.2 example line).
    arrow = "→" if current.endswith("）") else " →"
    if project_dir is None:
        return Resolution("plain", None, f"操作员：未判定（没有当前项目）；当前：{current}{arrow} 原样运行", None)

    try:
        owner_uid = stat(project_dir).st_uid
    except FileNotFoundError:
        owner_uid = None
    source = "项目目录属主" if owner_uid is not None else "新项目，取当前用户"
    if owner_uid is None and invoker is not None:
        owner_uid, source = invoker.uid, "新项目，取 sudo 发起人"
    elif owner_uid is None:
        owner_uid = euid
    try:
        entry = getpwuid(owner_uid)
    except KeyError:
        operator, owner = None, f"uid {owner_uid}（passwd 里查不到）"
    else:
        operator = Operator(entry.pw_name, entry.pw_uid, entry.pw_gid, entry.pw_dir)
        owner = operator.name

    def refuse(reason: str, remedy: str) -> Resolution:
        return Resolution("refuse", operator, f"操作员：{owner}（{source}）；当前：{current}{arrow} 拒绝",
                          f"{reason}：项目 {project_dir} 属于 {owner}；当前：{current}。{remedy}")

    if problem is not None:
        return refuse(f"sudo 发起人无效（{problem}）",
                      "请检查 sudo 的环境变量 SUDO_USER、SUDO_UID，或由 root 直接登录运行。")
    if operator is None:
        return refuse("项目属主没有账户",
                      f"请把项目目录交给操作员：sudo chown <操作员>:<操作员主组> {project_dir}")
    if euid != 0 and operator.uid == 0:
        return refuse("项目属于 root", "请用 sudo 或以 root 运行。")
    if euid != 0 and operator.uid != euid:
        return refuse("当前用户不是项目属主",
                      f"请以 {owner} 运行，或由 root 直接登录运行（会代表 {owner} 执行）。")
    if invoker is not None and operator.uid not in (0, invoker.uid):
        return refuse("sudo 发起人不是项目属主",
                      f"请切换到 {owner} 运行（需要 root 的步骤由 {owner} 加 sudo），"
                      f"或由 root 直接登录运行（会代表 {owner} 执行）。")
    if euid == 0 and operator.uid != 0:
        return Resolution("represent", operator,
                          f"操作员：{owner}（{source}）；当前：{current}{arrow} 项目侧以 {owner} 执行", None)
    return Resolution("self", operator, f"操作员：{owner}（{source}）；当前：{current}{arrow} 以 {owner} 执行", None)


def needs_reexec(resolution: Resolution, environ: Mapping[str, str] | None = None) -> bool:
    environ = os.environ if environ is None else environ
    return resolution.action == "represent" and ROOT_PARENT_MARKER not in environ


def _reexec_environment(operator, environ, keep, root_parent=False):
    if ROOT_PARENT_MARKER in keep:
        raise ValueError(f"{ROOT_PARENT_MARKER} is set only by the root parent form, never kept from the caller")
    assignments = {name: environ[name] for name in (*REEXEC_ENV_WHITELIST, *keep) if name in environ}
    assignments.update(HOME=operator.home, USER=operator.name, LOGNAME=operator.name)
    if root_parent:
        assignments[ROOT_PARENT_MARKER] = ROOT_PARENT_MARKER_VALUE
    payload = {name: assignments.pop(name) for name in dict.fromkeys(keep)
               if name in assignments and name not in ("HOME", "USER", "LOGNAME", ROOT_PARENT_MARKER)}
    return assignments, payload


def _close_environment_readers(readers):
    for descriptor in readers:
        try:
            os.close(descriptor)
        except OSError:
            pass


def _seal_environment(payload):
    if not payload:
        return ()
    remaining = json.dumps(payload, ensure_ascii=True).encode("ascii")
    readers = []
    writer = None
    offset = 0
    try:
        while offset < len(remaining):
            reader, writer = os.pipe()
            readers.append(reader)
            os.set_blocking(writer, False)
            written = os.write(writer, remaining[offset:])
            os.close(writer)
            writer = None
            if written <= 0:
                raise OSError("operator environment transport made no progress")
            offset += written
        return tuple(readers)
    except BaseException:
        if writer is not None:
            try:
                os.close(writer)
            except OSError:
                pass
        _close_environment_readers(readers)
        raise


def reexec_command(operator: Operator, script, args: Sequence[str], *, environ=None, keep=(), interpreter=None,
                   root_parent=False, env_fds=()) -> list:
    environ = os.environ if environ is None else environ
    assignments, payload = _reexec_environment(operator, environ, tuple(keep), root_parent)
    target = [*(interpreter or (sys.executable,)), os.path.abspath(script), *args]
    if payload:
        if not env_fds:
            raise ValueError("operator environment transport requires owned descriptors")
        target = [sys.executable, "-I", "-S", "-B", "-c", _ENVIRONMENT_BOOTSTRAP,
                  json.dumps(list(env_fds)), json.dumps(list(payload)), *target]
    return ["runuser", "-u", operator.name, "--", "env", "-i",
            *(f"{name}={value}" for name, value in assignments.items()),
            *target]


def exec_as_operator(operator: Operator, script, args: Sequence[str], *, environ=None, keep=(), interpreter=None,
                     inherit_fds=()):
    environ, keep = dict(os.environ if environ is None else environ), tuple(keep)
    _assignments, payload = _reexec_environment(operator, environ, keep)
    readers = _seal_environment(payload)
    try:
        command = reexec_command(operator, script, args, environ=environ, keep=keep,
                                 interpreter=interpreter, env_fds=readers)
        for descriptor in (*readers, *inherit_fds):
            os.set_inheritable(descriptor, True)
        sys.stdout.flush()
        sys.stderr.flush()
        os.execvp(command[0], command)
    finally:
        _close_environment_readers(readers)


def run_as_operator(operator: Operator, script, args: Sequence[str], *, environ=None, keep=(), interpreter=None,
                    pass_fds=()) -> int:
    environ, keep = dict(os.environ if environ is None else environ), tuple(keep)
    _assignments, payload = _reexec_environment(operator, environ, keep, root_parent=True)
    readers = _seal_environment(payload)
    try:
        command = reexec_command(operator, script, args, environ=environ, keep=keep, interpreter=interpreter,
                                 root_parent=True, env_fds=readers)
        sys.stdout.flush()
        sys.stderr.flush()
        child = subprocess.Popen(command, pass_fds=(*pass_fds, *readers))
    finally:
        _close_environment_readers(readers)

    def forward(number, _frame):
        child.send_signal(number)

    previous = {number: signal.signal(number, forward) for number in (signal.SIGINT, signal.SIGTERM)}
    try:
        code = child.wait()
    finally:
        for number, handler in previous.items():
            signal.signal(number, handler)
    return 128 - code if code < 0 else code


def _make_path(raw):
    from pathlib import Path

    return Path(raw)


DEPLOYMENT_LOCK_ENV = "HTTP_ZTP_DEPLOYMENT_LOCK"
SYSTEM_DEPLOYMENT_LOCK_DIR = _make_path("/run/http-ztp")
SYSTEM_DEPLOYMENT_LOCK_PATH = _make_path("/run/http-ztp/deployment.lock")


def resolve_http_root(anchor_file=None):
    """Deduce the HTTP-ZTP code tree root from ``anchor_file`` (defaults to this module)."""
    from pathlib import Path

    target = Path(__file__).resolve() if anchor_file is None else Path(os.path.abspath(anchor_file))
    candidates_to_scan = [target]
    try:
        resolved = target.resolve()
        if resolved != target:
            candidates_to_scan.append(resolved)
    except OSError:
        pass

    for base in candidates_to_scan:
        start = base if base.is_dir() else base.parent
        for candidate in (start, *start.parents):
            if (candidate / "DAY0-Prepare").is_dir() or (
                candidate / "tools" / "operator_identity.py"
            ).is_file():
                return candidate
    if anchor_file is None:
        return Path(__file__).resolve().parents[1]
    raise ValueError(f"cannot determine HTTP root from {anchor_file}")


def tree_owner_uid_gid(root, *, stat=None) -> tuple[int, int]:
    """Return ``(st_uid, st_gid)`` of the HTTP code tree root directory."""
    stat_fn = os.stat if stat is None else stat
    info = stat_fn(root)
    return info.st_uid, info.st_gid


def resolve_tree_operator(http_root=None, *, euid=None, environ=None, getpwuid=None,
                          getpwnam=None, stat=None) -> Resolution:
    """Resolve the operator from the owner of the bound HTTP code tree root (.18 K4)."""
    root = resolve_http_root() if http_root is None else _make_path(http_root)
    euid_val = os.geteuid() if euid is None else euid
    env_map = os.environ if environ is None else environ
    pwuid_fn = pwd.getpwuid if getpwuid is None else getpwuid
    pwnam_fn = pwd.getpwnam if getpwnam is None else getpwnam
    stat_fn = os.stat if stat is None else stat

    try:
        stat_fn(root)
    except FileNotFoundError:
        if euid_val != 0:
            try:
                current = pwuid_fn(euid_val).pw_name
            except KeyError:
                current = f"uid {euid_val}"
        elif "SUDO_USER" in env_map:
            current = f"root 经 sudo（发起人 {env_map['SUDO_USER']}）"
        else:
            current = "root（由 root 父进程启动）" if ROOT_PARENT_MARKER in env_map else "root 直接运行"
        arrow = "→" if current.endswith("）") else " →"
        return Resolution(
            "refuse",
            None,
            f"操作员：未知（代码树不存在）；当前：{current}{arrow} 拒绝",
            f"代码树目录不存在：{root}；当前：{current}。",
        )
    return resolve_operator(
        root, euid=euid_val, environ=env_map, getpwuid=pwuid_fn, getpwnam=pwnam_fn, stat=stat_fn
    )


def resolve_deployment_lock_path(http_root=None, *, allow_local_fallback: bool = True,
                                 platform_name: str | None = None, euid: int | None = None,
                                 environ: Mapping[str, str] | None = None,
                                 system_lock_path=None):
    """Return ``/run/http-ztp/deployment.lock`` on Linux management hosts or local fallback."""
    sys_lock = (
        SYSTEM_DEPLOYMENT_LOCK_PATH if system_lock_path is None else _make_path(system_lock_path)
    )
    if not allow_local_fallback:
        return sys_lock

    env_map = os.environ if environ is None else environ
    override = env_map.get(DEPLOYMENT_LOCK_ENV, "").strip()
    if override:
        if "\x00" in override:
            raise ValueError(f"{DEPLOYMENT_LOCK_ENV} must not contain NUL bytes: {override!r}")
        override_path = _make_path(override)
        if not override_path.is_absolute() or any(part in {".", ".."} for part in override_path.parts):
            raise ValueError(f"{DEPLOYMENT_LOCK_ENV} must be a canonical absolute path: {override!r}")
        return override_path

    plat = sys.platform if platform_name is None else platform_name
    uid = os.geteuid() if euid is None else euid
    if sys_lock.parent.is_dir() or (plat.startswith("linux") and uid == 0):
        return sys_lock
    root = resolve_http_root() if http_root is None else resolve_http_root(http_root)
    return root / ".deployment.lock"
