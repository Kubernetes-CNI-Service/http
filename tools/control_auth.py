"""Monitor control credential management and Apache role/URI authorization."""

from __future__ import annotations

import argparse
from contextlib import contextmanager, redirect_stderr
from dataclasses import dataclass
import fcntl
import getpass
import grp
import hashlib
import hmac
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import stat
import subprocess
import sys
from typing import Callable, Iterable, Iterator, Mapping, Sequence

AUTH_FILE = Path("/etc/http-ztp/control-users.htpasswd")
AUTH_DIRECTORY_MODE = 0o750
AUTH_FILE_MODE = 0o640
DIRECTORY_CREATE_MODE = 0o700
TEMP_FILE_MODE = 0o600
REQUIRED_UID = 0
REQUIRED_GID = 33
MAX_AUTH_FILE_SIZE = 4096
MAX_HTPASSWD_OUTPUT = 256
USERS = ("nvis", "admin")
LEGACY_WEB_USERS = frozenset({"cumulus"})
HTPASSWD_PROGRAM = "/usr/bin/htpasswd"
FACTORY_RECORDS = (
    b"nvis:$2y$12$p80y40fL.Wj9gYLR.8Dc4eSl8BUk1juMLR/iWoVAj/zbxgpcTDGyu\n"
    b"admin:$2y$12$2T6s9umUq6qHLbuKpsJe9OxbN6O1MCiWV2c9QTDhPi6/egm3LLcqa\n"
)

ROLE_READWRITE = "readwrite"
ROLE_READONLY = "readonly"
READWRITE_USERS = frozenset({"nvis"})
READONLY_USERS = frozenset({"admin"})
USER_ROLES: dict[str, str] = {
    "nvis": ROLE_READWRITE,
    "admin": ROLE_READONLY,
}
READONLY_METHODS = frozenset({"GET", "HEAD"})
WRITE_METHODS = frozenset({"POST"})
MUTATION_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
ALLOWED_METHODS = READONLY_METHODS | WRITE_METHODS

CONTROL_CGI_ROUTES = frozenset({
    "/monitor/control/ztp-monitor",
    "/cgi-bin/ztp-monitor-control",
    "/monitor/control/switch-collection",
    "/cgi-bin/switch-collection-control",
    "/monitor/control/manual-ztp",
    "/cgi-bin/manual-ztp-control",
})
_STATIC_MONITOR_PAGE_RE = re.compile(
    r"^/monitor/(?:|(?:topology/)?[A-Za-z0-9][A-Za-z0-9._-]*\.html)$"
)
_FORBIDDEN_MONITOR_SEGMENTS = frozenset({
    "status",
    "ztp-status",
    "99-output-monitor",
    "99-output-bringup",
})

_BCRYPT_RECORD = re.compile(r"^\$2y\$(\d\d)\$[./A-Za-z0-9]{53}$")
_SAFE_SUBPROCESS_ENV = {
    "LANG": "C",
    "LC_ALL": "C",
    "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
}
_CANDIDATE_PREFIX = ".control-users.candidate."
_RECOVERY_PREFIX = ".control-users.recovery."

CONTROL_AUTH_SHELL_PATH = Path(__file__).resolve().with_name("control-auth.py")

MONITOR_AUTHORITY_ROOT = Path("/var/lib/http-ztp-monitor-auth")
MONITOR_AUTHORITY_LOCK_NAME = "status.lock"
MONITOR_AUTHORITY_CACHE_NAME = "monitor-auth"
MONITOR_AUTHORITY_ROOT_MODE = 0o755
MONITOR_AUTHORITY_LOCK_MODE = 0o660
MONITOR_AUTHORITY_CACHE_MODE = 0o700
MONITOR_AUTHORITY_PRIVATE_MODE = 0o600
MONITOR_AUTHORITY_BREAKER_MAX_BYTES = 256
MONITOR_AUTHORITY_CACHE_MAX_BYTES = 512
MONITOR_AUTHORITY_BREAKER_SCHEMA = 1
MONITOR_AUTHORITY_CACHE_SCHEMA = 1
MONITOR_AUTHORITY_BREAKER_THRESHOLD = 3
MONITOR_AUTHORITY_FINAL_NAME = "factory-status.json"
MONITOR_AUTHORITY_RECOVERY_SCHEMA = 1
MONITOR_AUTHORITY_RECOVERY_PHASES = (
    "recovery-in-progress",
    "recovery-committed-cleanup-pending",
)
MONITOR_AUTHORITY_WWW_UID = 33
MONITOR_AUTHORITY_WWW_GID = 33
_MONITOR_CANDIDATE = re.compile(r"^\.factory-status\.[0-9a-f]{32}\.tmp$")
MONITOR_AUTHORITY_RECOVERY_WARNING = (
    "WARNING: explicit Monitor authority recovery reset invalid cache state; "
    "review the accepted www-data denial residual."
)
MONITOR_AUTHORITY_CLEANUP_DURABILITY_WARNING = (
    "WARNING: Monitor authority recovery committed, but marker cleanup "
    "durability is unknown; a stale completed marker may reappear after crash."
)
MONITOR_AUTHORITY_DECISION_TOKENS = (
    "attest-valid",
    "recovery-in-progress",
    "recovery-committed-cleanup-pending",
    "restart-allowed:complete;reset-invalid-cache=false",
    "restart-allowed:complete;reset-invalid-cache=true",
    "restart-allowed:marker-removal-durability-unknown;reset-invalid-cache=false",
    "restart-allowed:marker-removal-durability-unknown;reset-invalid-cache=true",
    "restart-blocked:marker-retained;reset-invalid-cache=false",
    "restart-blocked:marker-retained;reset-invalid-cache=true",
    "restart-blocked:marker-authority-uncertain;reset-invalid-cache=false",
    "restart-blocked:marker-authority-uncertain;reset-invalid-cache=true",
)


class ControlAuthError(RuntimeError):
    """The credential state or requested operation is unsafe."""


class MonitorAuthorityMarkerError(ControlAuthError):
    """A canonical recovery phase blocks routine authority readers."""

    def __init__(self, classification: str) -> None:
        if classification not in MONITOR_AUTHORITY_RECOVERY_PHASES:
            raise ValueError("invalid Monitor recovery marker classification")
        super().__init__(classification)
        self.classification = classification


class ControlAuthCommittedError(ControlAuthError):
    """A valid new target was selected, but post-commit verification failed."""

    def __init__(
        self,
        message: str,
        *,
        durable: bool | None,
        valid: bool | None,
        recovery_name: str | None = None,
    ) -> None:
        super().__init__(message)
        self.committed = True
        self.durable = durable
        self.valid = valid
        self.recovery_name = recovery_name


class ControlAuthIndeterminateError(ControlAuthError):
    """Publication state cannot be stated safely after a detected conflict."""

    def __init__(
        self,
        message: str,
        *,
        committed: bool | None,
        durable: bool | None,
        valid: bool | None,
        recovery_name: str | None = None,
    ) -> None:
        super().__init__(message)
        self.committed = committed
        self.durable = durable
        self.valid = valid
        self.recovery_name = recovery_name


class _MissingAuthFile(ControlAuthError):
    """The credential file does not exist in an otherwise valid directory."""


@dataclass(frozen=True)
class AuthSnapshot:
    """One validated read of the credential file."""

    data: bytes
    metadata: os.stat_result
    records: dict[str, str]


@dataclass(frozen=True)
class AuthorizationDecision:
    """Outcome of Apache upstream identity + URI/HTTP method role evaluation."""

    allowed: bool
    http_status: int
    user: str | None
    role: str | None
    reason: str


def control_auth_helper_sha256(helper_path: Path | str | None = None) -> str:
    """Return SHA-256 of the CLI forwarding shell (or this module if standalone)."""
    target = Path(helper_path) if helper_path is not None else CONTROL_AUTH_SHELL_PATH
    if not target.is_file():
        target = Path(__file__).resolve()
    return hashlib.sha256(target.read_bytes()).hexdigest()


def user_role(username: str | None) -> str | None:
    """Return ``'readwrite'`` for ``nvis``, ``'readonly'`` for ``admin``, else ``None``."""
    if not isinstance(username, str):
        return None
    return USER_ROLES.get(username)


def is_legacy_web_user(username: str | None) -> bool:
    """Return ``True`` when ``username`` names a retired pre-.18 web user (``cumulus``)."""
    return isinstance(username, str) and username in LEGACY_WEB_USERS


def _classify_uri(uri: str, allowed_routes: Iterable[str] | None) -> str | None:
    if not isinstance(uri, str) or not uri.startswith("/"):
        return None
    clean = uri.split("?", 1)[0]
    lowered = clean.casefold()
    if (
        "\x00" in clean
        or "\\" in clean
        or "//" in clean
        or "%2f" in lowered
        or "%2e" in lowered
        or "%5c" in lowered
    ):
        return None
    parts = clean.split("/")[1:]
    if any(part in {".", ".."} for part in parts):
        return None
    if allowed_routes is not None:
        route_set = set(allowed_routes)
        if clean not in route_set:
            return None
        if clean in CONTROL_CGI_ROUTES:
            return "control_cgi"
        return "static_monitor" if _STATIC_MONITOR_PAGE_RE.fullmatch(clean) else "control_cgi"
    if clean in CONTROL_CGI_ROUTES:
        return "control_cgi"
    if len(parts) >= 2 and parts[0] == "monitor" and parts[1] in _FORBIDDEN_MONITOR_SEGMENTS:
        return None
    if clean == "/monitor" or _STATIC_MONITOR_PAGE_RE.fullmatch(clean):
        return "static_monitor"
    return None


def authorize_request(
    *,
    remote_user: str | None,
    method: str,
    uri: str,
    auth_type: str | None = "Basic",
    require_auth_flag: str | None = "1",
    path_info: str = "",
    allowed_routes: Iterable[str] | None = None,
) -> AuthorizationDecision:
    """Evaluate Apache Basic-authenticated identity against the .18 K4 URI/method role matrix."""
    if require_auth_flag != "1":
        return AuthorizationDecision(False, 403, None, None, "control authentication is not enforced")
    if auth_type != "Basic":
        return AuthorizationDecision(False, 401, None, None, "invalid authentication type")
    if not isinstance(remote_user, str) or not remote_user:
        return AuthorizationDecision(False, 401, None, None, "missing authenticated user")
    if is_legacy_web_user(remote_user):
        return AuthorizationDecision(
            False,
            403,
            remote_user,
            None,
            "legacy web user cumulus is retired; use admin (read-only) or nvis (read-write)",
        )
    role = user_role(remote_user)
    if role is None:
        return AuthorizationDecision(False, 403, remote_user, None, "invalid control user")
    if path_info != "":
        return AuthorizationDecision(False, 403, remote_user, role, "path info is not allowed")

    route_kind = _classify_uri(uri, allowed_routes)
    if route_kind is None:
        return AuthorizationDecision(
            False,
            403,
            remote_user,
            role,
            "invalid control route" if allowed_routes is not None else "uri is not in publication allowlist",
        )

    verb = (method or "").upper()
    if role == ROLE_READONLY and verb in MUTATION_METHODS:
        return AuthorizationDecision(
            False,
            403,
            remote_user,
            role,
            "admin user is read-only; control/write operations require nvis",
        )
    if verb not in ALLOWED_METHODS:
        return AuthorizationDecision(False, 405, remote_user, role, "method not allowed")
    if verb in WRITE_METHODS:
        if route_kind != "control_cgi":
            return AuthorizationDecision(False, 405, remote_user, role, "method not allowed")
        if role != ROLE_READWRITE:
            return AuthorizationDecision(
                False,
                403,
                remote_user,
                role,
                "admin user is read-only; POST control actions require nvis",
            )
    return AuthorizationDecision(True, 200, remote_user, role, "authorized")


def authorize_cgi_environ(
    environ: Mapping[str, str] | None = None,
    *,
    allowed_script_names: Iterable[str] | None = None,
    allow_head: bool = True,
) -> AuthorizationDecision:
    """Evaluate a CGI ``os.environ`` mapping against the .18 K4 role matrix."""
    env = os.environ if environ is None else environ
    method = env.get("REQUEST_METHOD", "GET").upper()
    decision = authorize_request(
        remote_user=env.get("REMOTE_USER"),
        method=method,
        uri=env.get("SCRIPT_NAME", ""),
        auth_type=env.get("AUTH_TYPE"),
        require_auth_flag=env.get("CONTROL_REQUIRE_AUTH"),
        path_info=env.get("PATH_INFO", ""),
        allowed_routes=allowed_script_names or CONTROL_CGI_ROUTES,
    )
    if decision.allowed and method == "HEAD" and not allow_head:
        return AuthorizationDecision(False, 405, decision.user, decision.role, "method not allowed")
    return decision


def cgi_request_guard(
    environ: Mapping[str, str] | None = None,
    *,
    allowed_script_names: Iterable[str] | None = None,
    allow_head: bool = True,
) -> tuple[bool, str, int]:
    """Tuple adapter ``(allowed, reason, http_status)`` for Monitor control CGIs."""
    decision = authorize_cgi_environ(
        environ, allowed_script_names=allowed_script_names, allow_head=allow_head
    )
    return decision.allowed, ("" if decision.allowed else decision.reason), decision.http_status


# ---------------------------------------------------------------------------
# Credential file (.htpasswd) management
# ---------------------------------------------------------------------------


def _no_follow_flag() -> int:
    value = getattr(os, "O_NOFOLLOW", None)
    if value is None:
        raise ControlAuthError("O_NOFOLLOW support is required")
    return value


def _validate_call_contract(auth_path: Path | str, required_uid: int, required_gid: int) -> Path:
    path = Path(auth_path)
    if not path.is_absolute():
        raise ControlAuthError("credential path must be absolute")
    if path.name != AUTH_FILE.name or path.parent == path:
        raise ControlAuthError("credential path must name control-users.htpasswd")
    if required_uid < 0 or required_gid < 0:
        raise ControlAuthError("required owner and group ids must be non-negative")
    return path


def _validate_directory_metadata(
    metadata: os.stat_result, *, required_uid: int, required_gid: int
) -> None:
    if not stat.S_ISDIR(metadata.st_mode):
        raise ControlAuthError("credential parent must be a directory")
    if metadata.st_uid != required_uid:
        raise ControlAuthError(f"credential directory owner uid must be {required_uid}")
    if metadata.st_gid != required_gid:
        raise ControlAuthError(f"credential directory group gid must be {required_gid}")
    if stat.S_IMODE(metadata.st_mode) != AUTH_DIRECTORY_MODE:
        raise ControlAuthError("credential directory mode must be 0750")


def _validate_regular_metadata(
    metadata: os.stat_result, *, required_uid: int, required_gid: int
) -> None:
    if not stat.S_ISREG(metadata.st_mode):
        raise ControlAuthError("credential target must be a regular file")
    if metadata.st_nlink != 1:
        raise ControlAuthError("credential file link count must be exactly 1")
    if metadata.st_uid != required_uid:
        raise ControlAuthError(f"credential file owner uid must be {required_uid}")
    if metadata.st_gid != required_gid:
        raise ControlAuthError(f"credential file group gid must be {required_gid}")
    if stat.S_IMODE(metadata.st_mode) != AUTH_FILE_MODE:
        raise ControlAuthError("credential file mode must be 0640")
    if metadata.st_size == 0:
        raise ControlAuthError("credential file is empty")
    if metadata.st_size > MAX_AUTH_FILE_SIZE:
        raise ControlAuthError("credential file is too large")


def _open_auth_directory(
    auth_path: Path, *, required_uid: int, required_gid: int, create: bool
) -> int:
    directory = auth_path.parent
    dir_flags = (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | _no_follow_flag()
        | getattr(os, "O_CLOEXEC", 0)
    )
    created = False
    try:
        info = directory.lstat()
    except FileNotFoundError as exc:
        if not create:
            raise ControlAuthError("credential directory is missing") from exc
        try:
            os.mkdir(os.fspath(directory), DIRECTORY_CREATE_MODE)
            created = True
        except FileExistsError:
            pass
        except OSError as mkdir_exc:
            raise ControlAuthError("cannot create credential directory") from mkdir_exc
        info = directory.lstat()
    except OSError as exc:
        raise ControlAuthError("cannot inspect credential directory") from exc

    if not stat.S_ISDIR(info.st_mode):
        raise ControlAuthError("credential parent must be a directory")

    try:
        descriptor = os.open(os.fspath(directory), dir_flags)
    except OSError as exc:
        raise ControlAuthError("cannot open credential directory") from exc

    try:
        if created:
            current = os.fstat(descriptor)
            if current.st_uid != required_uid or current.st_gid != required_gid:
                os.fchown(descriptor, required_uid, required_gid)
            os.fchmod(descriptor, AUTH_DIRECTORY_MODE)
            os.fsync(descriptor)
        _validate_directory_metadata(
            os.fstat(descriptor), required_uid=required_uid, required_gid=required_gid
        )
    except Exception as exc:
        os.close(descriptor)
        if isinstance(exc, ControlAuthError):
            raise
        raise ControlAuthError("cannot secure credential directory") from exc
    return descriptor


@contextmanager
def _directory_lock(directory_descriptor: int, *, exclusive: bool) -> Iterator[None]:
    operation = fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH
    try:
        fcntl.flock(directory_descriptor, operation)
    except OSError as exc:
        raise ControlAuthError("cannot lock credential directory") from exc
    try:
        yield
    finally:
        try:
            fcntl.flock(directory_descriptor, fcntl.LOCK_UN)
        except OSError:
            pass


def _parse_records(data: bytes, *, expected_users: Sequence[str] = USERS) -> dict[str, str]:
    if not data:
        raise ControlAuthError("credential file is empty")
    if len(data) > MAX_AUTH_FILE_SIZE:
        raise ControlAuthError("credential file is too large")
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ControlAuthError("credential file must contain ASCII only") from exc
    if not text.endswith("\n") or text.endswith("\n\n"):
        raise ControlAuthError("credential file must have one final newline")

    records: dict[str, str] = {}
    for line in text[:-1].split("\n"):
        username, separator, password_hash = line.partition(":")
        if not separator:
            raise ControlAuthError("credential record must contain one separator")
        if username in records:
            raise ControlAuthError(f"duplicate credential user: {username}")
        records[username] = password_hash

    if set(records) != set(expected_users) or len(records) != len(expected_users):
        if tuple(expected_users) == USERS and "cumulus" in records:
            raise ControlAuthError(
                "legacy credential user cumulus must be migrated; "
                "credential users must be exactly nvis and admin"
            )
        raise ControlAuthError(
            f"credential users must be exactly {' and '.join(expected_users)}"
        )
    for username in expected_users:
        password_hash = records[username]
        match = _BCRYPT_RECORD.fullmatch(password_hash)
        if match is None:
            if password_hash.startswith("$2y$"):
                raise ControlAuthError(f"credential bcrypt record for {username} is malformed")
            raise ControlAuthError(f"credential record for {username} must use bcrypt $2y$")
        if match.group(1) != "12":
            raise ControlAuthError(
                f"credential bcrypt record for {username} must use cost 12"
            )
    return records


def _read_auth_snapshot(
    directory_descriptor: int,
    filename: str,
    *,
    required_uid: int,
    required_gid: int,
    expected_users: Sequence[str] = USERS,
) -> AuthSnapshot:
    flags = os.O_RDONLY | _no_follow_flag() | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        named_before = os.stat(filename, dir_fd=directory_descriptor, follow_symlinks=False)
    except FileNotFoundError as exc:
        raise _MissingAuthFile("credential file is missing") from exc
    except OSError as exc:
        raise ControlAuthError("cannot inspect credential file") from exc
    if stat.S_ISLNK(named_before.st_mode):
        raise ControlAuthError("credential target must not be a symlink")
    _validate_regular_metadata(named_before, required_uid=required_uid, required_gid=required_gid)

    try:
        descriptor = os.open(filename, flags, dir_fd=directory_descriptor)
    except FileNotFoundError as exc:
        raise _MissingAuthFile("credential file is missing") from exc
    except OSError as exc:
        raise ControlAuthError("cannot safely open credential file") from exc

    try:
        before = os.fstat(descriptor)
        _validate_regular_metadata(before, required_uid=required_uid, required_gid=required_gid)
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(descriptor, min(65536, MAX_AUTH_FILE_SIZE + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > MAX_AUTH_FILE_SIZE:
                raise ControlAuthError("credential file is too large")
        data = b"".join(chunks)
        after = os.fstat(descriptor)
        named_after = os.stat(filename, dir_fd=directory_descriptor, follow_symlinks=False)
        if (
            (before.st_dev, before.st_ino, before.st_size, getattr(before, "st_mtime_ns", 0))
            != (after.st_dev, after.st_ino, after.st_size, getattr(after, "st_mtime_ns", 0))
            or (after.st_dev, after.st_ino, after.st_size, getattr(after, "st_mtime_ns", 0))
            != (
                named_after.st_dev,
                named_after.st_ino,
                named_after.st_size,
                getattr(named_after, "st_mtime_ns", 0),
            )
            or len(data) != after.st_size
        ):
            raise ControlAuthError("credential file changed while being read")
        records = _parse_records(data, expected_users=expected_users)
        return AuthSnapshot(data=data, metadata=after, records=records)
    finally:
        os.close(descriptor)


def _write_candidate_and_publish(
    directory_descriptor: int,
    target_name: str,
    data: bytes,
    *,
    required_uid: int,
    required_gid: int,
    initial_only: bool,
) -> None:
    _parse_records(data)
    candidate_name = f"{_CANDIDATE_PREFIX}{os.getpid()}.{secrets.token_hex(16)}"
    flags = os.O_RDWR | os.O_CREAT | os.O_EXCL | _no_follow_flag() | getattr(os, "O_CLOEXEC", 0)
    fd = -1
    created = False
    try:
        try:
            fd = os.open(candidate_name, flags, TEMP_FILE_MODE, dir_fd=directory_descriptor)
            created = True
        except OSError as exc:
            raise ControlAuthError("cannot create credential candidate") from exc
        view = memoryview(data)
        written = 0
        while written < len(view):
            count = os.write(fd, view[written:])
            if count <= 0:
                raise ControlAuthError("short write to credential candidate")
            written += count
        current = os.fstat(fd)
        if current.st_uid != required_uid or current.st_gid != required_gid:
            os.fchown(fd, required_uid, required_gid)
        os.fchmod(fd, AUTH_FILE_MODE)
        os.fsync(fd)
        os.close(fd)
        fd = -1
        if initial_only:
            try:
                os.link(
                    candidate_name,
                    target_name,
                    src_dir_fd=directory_descriptor,
                    dst_dir_fd=directory_descriptor,
                    follow_symlinks=False,
                )
            except FileExistsError as exc:
                raise ControlAuthError("credential file appeared during initialization") from exc
            except OSError as exc:
                raise ControlAuthError("cannot publish credential file atomically") from exc
            try:
                os.unlink(candidate_name, dir_fd=directory_descriptor)
            except OSError as exc:
                created = False
                raise ControlAuthIndeterminateError(
                    "credential candidate cleanup failed after publication",
                    committed=True,
                    durable=False,
                    valid=False,
                ) from exc
            created = False
        else:
            try:
                os.replace(
                    candidate_name,
                    target_name,
                    src_dir_fd=directory_descriptor,
                    dst_dir_fd=directory_descriptor,
                )
            except OSError as exc:
                raise ControlAuthError("atomic credential replace failed") from exc
            created = False
        try:
            os.fsync(directory_descriptor)
        except OSError as exc:
            raise ControlAuthIndeterminateError(
                "credential directory fsync failed after publication",
                committed=True,
                durable=False,
                valid=True,
            ) from exc
    except BaseException as exc:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if created:
            try:
                os.unlink(candidate_name, dir_fd=directory_descriptor)
            except OSError:
                pass
        if isinstance(exc, ControlAuthError):
            raise
        raise ControlAuthError("cannot prepare credential candidate") from exc


def validate_auth_file(
    auth_path: Path | str = AUTH_FILE,
    *,
    required_uid: int = REQUIRED_UID,
    required_gid: int = REQUIRED_GID,
) -> AuthSnapshot:
    """Validate directory, metadata, contents, and bcrypt records."""
    path = _validate_call_contract(auth_path, required_uid, required_gid)
    directory_descriptor = _open_auth_directory(
        path, required_uid=required_uid, required_gid=required_gid, create=False
    )
    try:
        with _directory_lock(directory_descriptor, exclusive=False):
            return _read_auth_snapshot(
                directory_descriptor,
                path.name,
                required_uid=required_uid,
                required_gid=required_gid,
            )
    finally:
        os.close(directory_descriptor)


def ensure_auth_file(
    auth_path: Path | str = AUTH_FILE,
    *,
    required_uid: int = REQUIRED_UID,
    required_gid: int = REQUIRED_GID,
) -> bool:
    """Create the factory file only when absent; preserve valid existing bytes."""
    path = _validate_call_contract(auth_path, required_uid, required_gid)
    _parse_records(FACTORY_RECORDS)
    directory_descriptor = _open_auth_directory(
        path, required_uid=required_uid, required_gid=required_gid, create=True
    )
    try:
        with _directory_lock(directory_descriptor, exclusive=True):
            try:
                _read_auth_snapshot(
                    directory_descriptor,
                    path.name,
                    required_uid=required_uid,
                    required_gid=required_gid,
                )
                return False
            except _MissingAuthFile:
                pass
            _write_candidate_and_publish(
                directory_descriptor,
                path.name,
                FACTORY_RECORDS,
                required_uid=required_uid,
                required_gid=required_gid,
                initial_only=True,
            )
            return True
    finally:
        os.close(directory_descriptor)


def status_auth_file(
    auth_path: Path | str = AUTH_FILE,
    *,
    required_uid: int = REQUIRED_UID,
    required_gid: int = REQUIRED_GID,
) -> dict[str, bool]:
    """Return exact machine status; True while any user retains a factory verifier."""
    factory_map = _parse_records(FACTORY_RECORDS)
    try:
        snapshot = validate_auth_file(
            auth_path, required_uid=required_uid, required_gid=required_gid
        )
    except ControlAuthError:
        return {"valid": False, "factory_records_active": False}
    return {
        "valid": True,
        "factory_records_active": bool(_active_factory_users(snapshot.records, factory_map)),
    }


_LEGACY_CUMULUS_FACTORY_LINE_SHA256 = (
    "503d66d2392e60e24306ed201cf57f9ce8117a0dbcdd05a361de712002199ee6"
)
_LEGACY_V3123_NVIS_LINE_SHA256 = (
    "31f7d8b4af798dd3c140b3731afa402736f9c6901b8e16bd4c973b59681c397b"
)
_LEGACY_V3123_ADMIN_LINE_SHA256 = (
    "74a285e0b54ce55dc508d2133c2c18276b6932db6abe22161d0ae4912d7be2aa"
)


def _active_factory_users(
    records: Mapping[str, str], factory_map: Mapping[str, str]
) -> list[str]:
    active: list[str] = []
    nvis_verifier = records["nvis"]
    nvis_line = f"nvis:{nvis_verifier}\n".encode("ascii")
    if hmac.compare_digest(nvis_verifier, factory_map["nvis"]) or hmac.compare_digest(
        hashlib.sha256(nvis_line).hexdigest(),
        _LEGACY_V3123_NVIS_LINE_SHA256,
    ):
        active.append("nvis")
    admin_verifier = records["admin"]
    legacy_line = f'    b"cumulus:{admin_verifier}\\n"\n'.encode("ascii")
    admin_line = f"admin:{admin_verifier}\n".encode("ascii")
    if (
        hmac.compare_digest(admin_verifier, factory_map["admin"])
        or hmac.compare_digest(
            hashlib.sha256(legacy_line).hexdigest(),
            _LEGACY_CUMULUS_FACTORY_LINE_SHA256,
        )
        or hmac.compare_digest(
            hashlib.sha256(admin_line).hexdigest(),
            _LEGACY_V3123_ADMIN_LINE_SHA256,
        )
    ):
        active.append("admin")
    return active


def migrate_legacy_auth_file(
    auth_path: Path | str = AUTH_FILE,
    *,
    required_uid: int = REQUIRED_UID,
    required_gid: int = REQUIRED_GID,
) -> dict[str, object]:
    """Migrate a pre-.18 ``(nvis, cumulus)`` file to ``(nvis, admin)`` preserving verifiers."""
    path = _validate_call_contract(auth_path, required_uid, required_gid)
    factory_map = _parse_records(FACTORY_RECORDS)
    directory_descriptor = _open_auth_directory(
        path, required_uid=required_uid, required_gid=required_gid, create=False
    )
    try:
        with _directory_lock(directory_descriptor, exclusive=True):
            try:
                current = _read_auth_snapshot(
                    directory_descriptor,
                    path.name,
                    required_uid=required_uid,
                    required_gid=required_gid,
                    expected_users=USERS,
                )
                factory_users = _active_factory_users(current.records, factory_map)
                return {
                    "migrated": False,
                    "valid": True,
                    "factory_records_active": bool(factory_users),
                    "factory_users": factory_users,
                }
            except ControlAuthError:
                pass
            legacy = _read_auth_snapshot(
                directory_descriptor,
                path.name,
                required_uid=required_uid,
                required_gid=required_gid,
                expected_users=("nvis", "cumulus"),
            )
            lines: list[bytes] = []
            for raw_line in legacy.data[:-1].split(b"\n"):
                uname, _sep, pwhash = raw_line.decode("ascii").partition(":")
                mapped = "admin" if uname == "cumulus" else uname
                lines.append(f"{mapped}:{pwhash}".encode("ascii"))
            merged = b"\n".join(lines) + b"\n"
            merged_records = _parse_records(merged)
            _write_candidate_and_publish(
                directory_descriptor,
                path.name,
                merged,
                required_uid=required_uid,
                required_gid=required_gid,
                initial_only=False,
            )
            factory_users = _active_factory_users(merged_records, factory_map)
            return {
                "migrated": True,
                "valid": True,
                "factory_records_active": bool(factory_users),
                "factory_users": factory_users,
            }
    finally:
        os.close(directory_descriptor)


def _read_new_password(user: str, password_reader: Callable[[str], str]) -> bytes:
    first = password_reader(f"New Monitor control password for {user}: ")
    second = password_reader("Confirm new Monitor control password: ")
    if not isinstance(first, str) or not isinstance(second, str):
        raise ControlAuthError("password input must be text")
    try:
        first_bytes = first.encode("ascii")
        second_bytes = second.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ControlAuthError("password must contain printable ASCII only") from exc
    if not hmac.compare_digest(first_bytes, second_bytes):
        raise ControlAuthError("password confirmation does not match")
    if not 12 <= len(first_bytes) <= 72:
        raise ControlAuthError("password length must be between 12 and 72 bytes")
    if any(value < 0x20 or value > 0x7E for value in first_bytes):
        raise ControlAuthError("password must contain printable ASCII only")
    return first_bytes


def _generated_record(
    user: str,
    password: bytes,
    *,
    runner: Callable[..., object],
    htpasswd_program: str,
) -> str:
    argv = (htpasswd_program, "-niB", "-C", "12", user)
    try:
        completed = runner(
            argv,
            input=password + b"\n",
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=dict(_SAFE_SUBPROCESS_ENV),
            check=False,
            timeout=30,
        )
    except Exception:
        raise ControlAuthError("htpasswd execution failed") from None
    if getattr(completed, "returncode", None) != 0:
        raise ControlAuthError("htpasswd rejected the password update")
    output = getattr(completed, "stdout", None)
    if not isinstance(output, bytes):
        raise ControlAuthError("htpasswd returned an invalid record")
    if len(output) > MAX_HTPASSWD_OUTPUT:
        raise ControlAuthError("htpasswd record output is too large")
    record_output = output[:-1] if output.endswith(b"\n\n") else output
    if not record_output.endswith(b"\n") or record_output.count(b"\n") != 1:
        raise ControlAuthError("htpasswd must return one final-newline record")
    try:
        line = record_output[:-1].decode("ascii")
    except UnicodeDecodeError as exc:
        raise ControlAuthError("htpasswd record must contain ASCII only") from exc
    generated_user, separator, password_hash = line.partition(":")
    if not separator or generated_user != user:
        raise ControlAuthError("htpasswd output must name the selected user")
    match = _BCRYPT_RECORD.fullmatch(password_hash)
    if match is None or match.group(1) != "12":
        raise ControlAuthError("htpasswd output must be one bcrypt cost-12 record")
    return password_hash


def _merge_record(snapshot: AuthSnapshot, user: str, password_hash: str) -> bytes:
    if snapshot.records[user] == password_hash:
        raise ControlAuthError("htpasswd did not change the selected user")
    output: list[bytes] = []
    for line in snapshot.data[:-1].split(b"\n"):
        username = line.split(b":", 1)[0].decode("ascii")
        if username == user:
            output.append(f"{user}:{password_hash}".encode("ascii"))
        else:
            output.append(line)
    merged = b"\n".join(output) + b"\n"
    _parse_records(merged)
    return merged


def rotate_auth_file(
    auth_path: Path | str = AUTH_FILE,
    *,
    user: str,
    required_uid: int = REQUIRED_UID,
    required_gid: int = REQUIRED_GID,
    password_reader: Callable[[str], str] = getpass.getpass,
    runner: Callable[..., object] = subprocess.run,
    htpasswd_program: str = HTPASSWD_PROGRAM,
) -> dict[str, object]:
    """Rotate one exact user with the secret transported through stdin only."""
    if user not in USERS:
        if is_legacy_web_user(user):
            raise ControlAuthError(
                "legacy web user cumulus is retired; user must be exactly nvis or admin"
            )
        raise ControlAuthError("user must be exactly nvis or admin")
    if not htpasswd_program.startswith("/"):
        raise ControlAuthError("htpasswd program path must be absolute")
    path = _validate_call_contract(auth_path, required_uid, required_gid)
    factory_map = _parse_records(FACTORY_RECORDS)
    directory_descriptor = _open_auth_directory(
        path, required_uid=required_uid, required_gid=required_gid, create=False
    )
    try:
        with _directory_lock(directory_descriptor, exclusive=False):
            _read_auth_snapshot(
                directory_descriptor,
                path.name,
                required_uid=required_uid,
                required_gid=required_gid,
            )

        password = _read_new_password(user, password_reader)
        password_hash = _generated_record(
            user, password, runner=runner, htpasswd_program=htpasswd_program
        )

        with _directory_lock(directory_descriptor, exclusive=True):
            current = _read_auth_snapshot(
                directory_descriptor,
                path.name,
                required_uid=required_uid,
                required_gid=required_gid,
            )
            merged = _merge_record(current, user, password_hash)
            _write_candidate_and_publish(
                directory_descriptor,
                path.name,
                merged,
                required_uid=required_uid,
                required_gid=required_gid,
                initial_only=False,
            )
            final = _read_auth_snapshot(
                directory_descriptor,
                path.name,
                required_uid=required_uid,
                required_gid=required_gid,
            )
            factory_users = _active_factory_users(final.records, factory_map)
            return {
                "valid": True,
                "factory_records_active": bool(factory_users),
                "factory_users": factory_users,
            }
    finally:
        os.close(directory_descriptor)


# ---------------------------------------------------------------------------
# Lightweight Monitor cache authority & semantic parser compatibility
# ---------------------------------------------------------------------------


def _canonical_monitor_payload(payload: dict[str, object]) -> bytes:
    try:
        rendered = json.dumps(
            payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        )
        return (rendered + "\n").encode("ascii")
    except (TypeError, UnicodeError, ValueError) as exc:
        raise ControlAuthError("Monitor authority payload is not canonical") from exc


def parse_monitor_authority_breaker(data: bytes) -> dict[str, int] | None:
    """Validate the canonical breaker grammar shared with the Monitor CGI."""
    if type(data) is not bytes or len(data) > MONITOR_AUTHORITY_BREAKER_MAX_BYTES:
        raise ControlAuthError("Monitor authority breaker payload is invalid")
    if not data:
        return None
    try:
        payload = json.loads(data.decode("ascii"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ControlAuthError("Monitor authority breaker payload is invalid") from exc
    expected_keys = {
        "schema_version", "contaminant_dev", "contaminant_ino", "failure_count",
    }
    if (
        not isinstance(payload, dict)
        or set(payload) != expected_keys
        or type(payload.get("schema_version")) is not int
        or payload["schema_version"] != MONITOR_AUTHORITY_BREAKER_SCHEMA
        or type(payload.get("contaminant_dev")) is not int
        or payload["contaminant_dev"] < 0
        or type(payload.get("contaminant_ino")) is not int
        or payload["contaminant_ino"] <= 0
        or type(payload.get("failure_count")) is not int
        or not 1 <= payload["failure_count"] <= MONITOR_AUTHORITY_BREAKER_THRESHOLD
        or data != _canonical_monitor_payload(payload)
    ):
        raise ControlAuthError("Monitor authority breaker payload is invalid")
    return payload


def build_monitor_authority_breaker(
    *, contaminant_dev: int, contaminant_ino: int, failure_count: int
) -> bytes:
    data = _canonical_monitor_payload({
        "schema_version": MONITOR_AUTHORITY_BREAKER_SCHEMA,
        "contaminant_dev": contaminant_dev,
        "contaminant_ino": contaminant_ino,
        "failure_count": failure_count,
    })
    parse_monitor_authority_breaker(data)
    return data


def _validated_monitor_helper_digest(expected_helper_sha256: str) -> str:
    if (
        type(expected_helper_sha256) is not str
        or len(expected_helper_sha256) != 64
        or any(ch not in "0123456789abcdef" for ch in expected_helper_sha256)
    ):
        raise ControlAuthError("Monitor helper digest is invalid")
    return expected_helper_sha256


def parse_monitor_authority_cache(data: bytes, *, expected_helper_sha256: str) -> bool:
    digest = _validated_monitor_helper_digest(expected_helper_sha256)
    if type(data) is not bytes or not data or len(data) > MONITOR_AUTHORITY_CACHE_MAX_BYTES:
        raise ControlAuthError("Monitor authority cache payload is invalid")
    try:
        payload = json.loads(data.decode("ascii"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ControlAuthError("Monitor authority cache payload is invalid") from exc
    if (
        not isinstance(payload, dict)
        or set(payload) != {"schema_version", "factory_records_active", "helper_sha256"}
        or type(payload.get("schema_version")) is not int
        or payload["schema_version"] != MONITOR_AUTHORITY_CACHE_SCHEMA
        or type(payload.get("factory_records_active")) is not bool
        or payload.get("helper_sha256") != digest
        or data != _canonical_monitor_payload(payload)
    ):
        raise ControlAuthError("Monitor authority cache payload is invalid")
    return payload["factory_records_active"]


def build_monitor_authority_cache(
    factory_records_active: bool, *, expected_helper_sha256: str
) -> bytes:
    if type(factory_records_active) is not bool:
        raise ControlAuthError("Monitor authority cache value is invalid")
    digest = _validated_monitor_helper_digest(expected_helper_sha256)
    data = _canonical_monitor_payload({
        "schema_version": MONITOR_AUTHORITY_CACHE_SCHEMA,
        "factory_records_active": factory_records_active,
        "helper_sha256": digest,
    })
    parse_monitor_authority_cache(data, expected_helper_sha256=digest)
    return data


def parse_monitor_authority_recovery_marker(data: bytes) -> dict[str, object]:
    if type(data) is not bytes or not data or len(data) > MONITOR_AUTHORITY_CACHE_MAX_BYTES:
        raise ControlAuthError("Monitor authority recovery marker is invalid")
    try:
        payload = json.loads(data.decode("ascii"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ControlAuthError("Monitor authority recovery marker is invalid") from exc
    if (
        not isinstance(payload, dict)
        or set(payload) != {"phase", "schema_version"}
        or type(payload.get("schema_version")) is not int
        or payload["schema_version"] != MONITOR_AUTHORITY_RECOVERY_SCHEMA
        or type(payload.get("phase")) is not str
        or payload["phase"] not in MONITOR_AUTHORITY_RECOVERY_PHASES
        or data != _canonical_monitor_payload(payload)
    ):
        raise ControlAuthError("Monitor authority recovery marker is invalid")
    return payload


def build_monitor_authority_recovery_marker(phase: str) -> bytes:
    if type(phase) is not str or phase not in MONITOR_AUTHORITY_RECOVERY_PHASES:
        raise ControlAuthError("Monitor authority recovery phase is invalid")
    return _canonical_monitor_payload({
        "phase": phase,
        "schema_version": MONITOR_AUTHORITY_RECOVERY_SCHEMA,
    })


def monitor_web_identity() -> tuple[int, int]:
    try:
        account = pwd.getpwnam("www-data")
        group = grp.getgrnam("www-data")
    except KeyError as exc:
        raise ControlAuthError("Ubuntu www-data account/group is missing") from exc
    if (
        account.pw_uid != MONITOR_AUTHORITY_WWW_UID
        or account.pw_gid != MONITOR_AUTHORITY_WWW_GID
        or group.gr_gid != MONITOR_AUTHORITY_WWW_GID
    ):
        raise ControlAuthError("Ubuntu www-data uid/gid must both be exactly 33")
    return account.pw_uid, group.gr_gid


def _resolve_authority_options(
    authority_root: Path | str,
    authority_boundary: Path | str,
    required_root_uid: int,
    required_root_gid: int,
    required_web_uid: int | None,
    required_web_gid: int | None,
    expected_helper_sha256: str | None,
) -> tuple[Path, Path, int, int, str]:
    root = Path(authority_root)
    boundary = Path(authority_boundary)
    if not root.is_absolute() or not boundary.is_absolute():
        raise ControlAuthError("Monitor authority paths must be absolute")
    if root == boundary or boundary not in root.parents:
        raise ControlAuthError("Monitor authority root is outside its boundary")
    digest = (
        control_auth_helper_sha256()
        if expected_helper_sha256 is None
        else _validated_monitor_helper_digest(expected_helper_sha256)
    )
    if required_web_uid is None or required_web_gid is None:
        web_uid, web_gid = monitor_web_identity()
        required_web_uid = web_uid if required_web_uid is None else required_web_uid
        required_web_gid = web_gid if required_web_gid is None else required_web_gid
    if min(required_root_uid, required_root_gid, required_web_uid, required_web_gid) < 0:
        raise ControlAuthError("Monitor authority ids must be non-negative")
    return root, boundary, required_web_uid, required_web_gid, digest


def _validate_authority_structure(
    root: Path,
    boundary: Path,
    *,
    required_root_uid: int,
    required_root_gid: int,
    required_web_uid: int,
    required_web_gid: int,
) -> tuple[Path, Path, list[str]]:
    parent_info = root.parent.lstat()
    if (
        not stat.S_ISDIR(parent_info.st_mode)
        or parent_info.st_uid != required_root_uid
        or stat.S_IMODE(parent_info.st_mode) & 0o022
    ):
        raise ControlAuthError("Monitor authority parent must be root-owned and non-writable")
    if boundary != root.parent:
        anc = root.parent.parent
        while True:
            b_info = anc.lstat()
            if (
                not stat.S_ISDIR(b_info.st_mode)
                or b_info.st_uid != required_root_uid
                or stat.S_IMODE(b_info.st_mode) & 0o022
            ):
                raise ControlAuthError("Monitor authority boundary is unsafe")
            if anc == boundary:
                break
            if anc.parent == anc:
                raise ControlAuthError("Monitor authority root is outside its boundary")
            anc = anc.parent

    try:
        root_info = root.lstat()
    except FileNotFoundError as exc:
        raise ControlAuthError("Monitor authority root is missing") from exc
    if (
        not stat.S_ISDIR(root_info.st_mode)
        or root_info.st_uid != required_root_uid
        or root_info.st_gid != required_root_gid
        or stat.S_IMODE(root_info.st_mode) != MONITOR_AUTHORITY_ROOT_MODE
    ):
        raise ControlAuthError("Monitor authority root must be root:root mode 0755")

    lock_path = root / MONITOR_AUTHORITY_LOCK_NAME
    cache_path = root / MONITOR_AUTHORITY_CACHE_NAME
    if set(os.listdir(root)) != {MONITOR_AUTHORITY_LOCK_NAME, MONITOR_AUTHORITY_CACHE_NAME}:
        raise ControlAuthError("Monitor authority root contains an unknown entry")

    lock_info = lock_path.lstat()
    if (
        not stat.S_ISREG(lock_info.st_mode)
        or lock_info.st_nlink != 1
        or lock_info.st_uid != required_root_uid
        or lock_info.st_gid != required_web_gid
        or stat.S_IMODE(lock_info.st_mode) != MONITOR_AUTHORITY_LOCK_MODE
        or lock_info.st_size > MONITOR_AUTHORITY_BREAKER_MAX_BYTES
    ):
        raise ControlAuthError("Monitor authority lock metadata is invalid")

    cache_info = cache_path.lstat()
    if (
        not stat.S_ISDIR(cache_info.st_mode)
        or cache_info.st_uid != required_web_uid
        or cache_info.st_gid != required_web_gid
        or stat.S_IMODE(cache_info.st_mode) != MONITOR_AUTHORITY_CACHE_MODE
    ):
        raise ControlAuthError("Monitor cache directory must be www-data mode 0700")

    entries = sorted(os.listdir(cache_path))
    for name in entries:
        if name != MONITOR_AUTHORITY_FINAL_NAME and _MONITOR_CANDIDATE.fullmatch(name) is None:
            raise ControlAuthError("Monitor cache directory contains an unknown entry")
        leaf = (cache_path / name).lstat()
        if (
            not stat.S_ISREG(leaf.st_mode)
            or leaf.st_nlink != 1
            or leaf.st_uid != required_web_uid
            or leaf.st_gid != required_web_gid
            or stat.S_IMODE(leaf.st_mode) != MONITOR_AUTHORITY_PRIVATE_MODE
            or leaf.st_size > MONITOR_AUTHORITY_CACHE_MAX_BYTES
        ):
            raise ControlAuthError("Monitor cache leaf metadata is invalid")
    return lock_path, cache_path, entries


def _validate_authority_tree(
    root: Path,
    boundary: Path,
    *,
    required_root_uid: int,
    required_root_gid: int,
    required_web_uid: int,
    required_web_gid: int,
    expected_helper_sha256: str,
) -> tuple[Path, Path]:
    lock_path, cache_path, entries = _validate_authority_structure(
        root,
        boundary,
        required_root_uid=required_root_uid,
        required_root_gid=required_root_gid,
        required_web_uid=required_web_uid,
        required_web_gid=required_web_gid,
    )
    parse_monitor_authority_breaker(lock_path.read_bytes())

    phases: list[str] = []
    for name in entries:
        payload = (cache_path / name).read_bytes()
        if name == MONITOR_AUTHORITY_FINAL_NAME:
            parse_monitor_authority_cache(payload, expected_helper_sha256=expected_helper_sha256)
        else:
            marker = parse_monitor_authority_recovery_marker(payload)
            phases.append(str(marker["phase"]))
    if len(phases) > 1:
        raise ControlAuthError("Monitor cache directory contains ambiguous recovery state")
    if phases:
        raise MonitorAuthorityMarkerError(phases[0])
    return lock_path, cache_path


def provision_monitor_authority(
    authority_root: Path | str = MONITOR_AUTHORITY_ROOT,
    *,
    authority_boundary: Path | str = Path("/"),
    required_root_uid: int = 0,
    required_root_gid: int = 0,
    required_web_uid: int | None = None,
    required_web_gid: int | None = None,
    expected_helper_sha256: str | None = None,
) -> None:
    """Provision Monitor cache authority directory/lock if absent and validate."""
    root, boundary, web_uid, web_gid, digest = _resolve_authority_options(
        authority_root, authority_boundary, required_root_uid, required_root_gid,
        required_web_uid, required_web_gid, expected_helper_sha256,
    )
    if os.geteuid() != required_root_uid:
        raise ControlAuthError("Monitor authority provisioning requires root identity")
    try:
        if not root.exists() and not root.is_symlink():
            os.mkdir(os.fspath(root), 0o700)
            os.chown(os.fspath(root), required_root_uid, required_root_gid, follow_symlinks=False)
            os.chmod(os.fspath(root), MONITOR_AUTHORITY_ROOT_MODE)
        lock_path = root / MONITOR_AUTHORITY_LOCK_NAME
        if not lock_path.exists() and not lock_path.is_symlink():
            fd = os.open(
                os.fspath(lock_path),
                os.O_RDWR | os.O_CREAT | os.O_EXCL | _no_follow_flag(),
                0o600,
            )
            try:
                os.fchown(fd, required_root_uid, web_gid)
                os.fchmod(fd, MONITOR_AUTHORITY_LOCK_MODE)
                os.fsync(fd)
            finally:
                os.close(fd)
        cache_path = root / MONITOR_AUTHORITY_CACHE_NAME
        if not cache_path.exists() and not cache_path.is_symlink():
            os.mkdir(os.fspath(cache_path), 0o700)
            os.chown(os.fspath(cache_path), web_uid, web_gid, follow_symlinks=False)
            os.chmod(os.fspath(cache_path), MONITOR_AUTHORITY_CACHE_MODE)
    except OSError as exc:
        raise ControlAuthError("cannot provision Monitor authority") from exc
    _validate_authority_tree(
        root, boundary,
        required_root_uid=required_root_uid, required_root_gid=required_root_gid,
        required_web_uid=web_uid, required_web_gid=web_gid,
        expected_helper_sha256=digest,
    )


def attest_monitor_authority(
    authority_root: Path | str = MONITOR_AUTHORITY_ROOT,
    *,
    authority_boundary: Path | str = Path("/"),
    required_root_uid: int = 0,
    required_root_gid: int = 0,
    required_web_uid: int | None = None,
    required_web_gid: int | None = None,
    expected_helper_sha256: str | None = None,
) -> None:
    """Read-only validation of Monitor cache authority."""
    root, boundary, web_uid, web_gid, digest = _resolve_authority_options(
        authority_root, authority_boundary, required_root_uid, required_root_gid,
        required_web_uid, required_web_gid, expected_helper_sha256,
    )
    try:
        _validate_authority_tree(
            root, boundary,
            required_root_uid=required_root_uid, required_root_gid=required_root_gid,
            required_web_uid=web_uid, required_web_gid=web_gid,
            expected_helper_sha256=digest,
        )
    except ControlAuthError:
        raise
    except OSError as exc:
        raise ControlAuthError("Monitor authority attestation failed") from exc


def recover_monitor_authority(
    authority_root: Path | str = MONITOR_AUTHORITY_ROOT,
    *,
    authority_boundary: Path | str = Path("/"),
    required_root_uid: int = 0,
    required_root_gid: int = 0,
    required_web_uid: int | None = None,
    required_web_gid: int | None = None,
    expected_helper_sha256: str | None = None,
) -> dict[str, object]:
    """Reset invalid Monitor cache leaves/breaker while service writers are stopped."""
    root, boundary, web_uid, web_gid, digest = _resolve_authority_options(
        authority_root, authority_boundary, required_root_uid, required_root_gid,
        required_web_uid, required_web_gid, expected_helper_sha256,
    )
    if os.geteuid() != required_root_uid:
        raise ControlAuthError("Monitor authority recovery requires root identity")

    try:
        lock_path, cache_path, entries = _validate_authority_structure(
            root,
            boundary,
            required_root_uid=required_root_uid,
            required_root_gid=required_root_gid,
            required_web_uid=web_uid,
            required_web_gid=web_gid,
        )
        lock_bytes = lock_path.read_bytes()
        leaf_payloads = {name: (cache_path / name).read_bytes() for name in entries}
    except ControlAuthError:
        raise
    except OSError as exc:
        raise ControlAuthError("Monitor authority recovery precheck failed") from exc

    try:
        parse_monitor_authority_breaker(lock_bytes)
        reset_breaker = False
    except ControlAuthError:
        reset_breaker = True

    markers: list[tuple[str, str]] = []
    removals: list[str] = []
    for name in entries:
        payload = leaf_payloads[name]
        if name == MONITOR_AUTHORITY_FINAL_NAME:
            try:
                parse_monitor_authority_cache(payload, expected_helper_sha256=digest)
            except ControlAuthError:
                removals.append(name)
        else:
            try:
                parsed_marker = parse_monitor_authority_recovery_marker(payload)
                markers.append((name, str(parsed_marker["phase"])))
            except ControlAuthError:
                removals.append(name)

    if len(markers) > 1:
        raise ControlAuthError("Monitor cache directory contains ambiguous recovery state")

    if not reset_breaker and not removals and not markers:
        attest_monitor_authority(
            root, authority_boundary=boundary,
            required_root_uid=required_root_uid, required_root_gid=required_root_gid,
            required_web_uid=web_uid, required_web_gid=web_gid,
            expected_helper_sha256=digest,
        )
        return {"cleanup": "complete", "recovery_committed": True, "restart_allowed": True}

    only_committed_marker = (
        not reset_breaker
        and not removals
        and len(markers) == 1
        and markers[0][1] == "recovery-committed-cleanup-pending"
    )
    if not only_committed_marker:
        print(MONITOR_AUTHORITY_RECOVERY_WARNING, file=sys.stderr)

    try:
        if reset_breaker:
            lock_fd = os.open(
                os.fspath(lock_path),
                os.O_WRONLY | _no_follow_flag() | getattr(os, "O_CLOEXEC", 0),
            )
            try:
                f_info = os.fstat(lock_fd)
                if (
                    not stat.S_ISREG(f_info.st_mode)
                    or f_info.st_nlink != 1
                    or f_info.st_uid != required_root_uid
                    or f_info.st_gid != web_gid
                    or stat.S_IMODE(f_info.st_mode) != MONITOR_AUTHORITY_LOCK_MODE
                ):
                    raise ControlAuthError("Monitor authority lock metadata is invalid")
                os.ftruncate(lock_fd, 0)
                os.fsync(lock_fd)
            finally:
                os.close(lock_fd)
        for name in [*removals, *(item[0] for item in markers)]:
            os.unlink(os.fspath(cache_path / name))
        cache_dir_fd = os.open(
            os.fspath(cache_path),
            os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | _no_follow_flag() | getattr(os, "O_CLOEXEC", 0),
        )
        try:
            os.fsync(cache_dir_fd)
        finally:
            os.close(cache_dir_fd)
    except ControlAuthError:
        raise
    except OSError as exc:
        raise ControlAuthError("Monitor authority recovery failed") from exc

    attest_monitor_authority(
        root, authority_boundary=boundary,
        required_root_uid=required_root_uid, required_root_gid=required_root_gid,
        required_web_uid=web_uid, required_web_gid=web_gid,
        expected_helper_sha256=digest,
    )
    return {"cleanup": "complete", "recovery_committed": True, "restart_allowed": True}


def monitor_authority_recovery_decision(payload: object, diagnostics: str) -> str:
    if (
        not isinstance(payload, dict)
        or set(payload) != {"cleanup", "recovery_committed", "restart_allowed"}
        or payload.get("recovery_committed") is not True
        or type(payload.get("restart_allowed")) is not bool
        or payload.get("cleanup") not in {
            "complete", "marker-retained",
            "marker-removal-durability-unknown", "marker-authority-uncertain",
        }
    ):
        raise ControlAuthError("invalid Monitor recovery decision payload")
    cleanup = str(payload["cleanup"])
    restart_allowed = payload["restart_allowed"]
    if (cleanup in {"complete", "marker-removal-durability-unknown"}) is not restart_allowed:
        raise ControlAuthError("invalid Monitor recovery restart decision")
    if type(diagnostics) is not str:
        raise ControlAuthError("invalid Monitor recovery diagnostics")
    recovery_warning = MONITOR_AUTHORITY_RECOVERY_WARNING + "\n"
    cleanup_warning = MONITOR_AUTHORITY_CLEANUP_DURABILITY_WARNING + "\n"
    reset_invalid_cache = diagnostics.startswith(recovery_warning)
    expected_diagnostics = recovery_warning if reset_invalid_cache else ""
    if cleanup == "marker-removal-durability-unknown":
        expected_diagnostics += cleanup_warning
    if diagnostics != expected_diagnostics:
        raise ControlAuthError("invalid Monitor recovery diagnostics")
    prefix = "restart-allowed" if restart_allowed else "restart-blocked"
    flag = "true" if reset_invalid_cache else "false"
    token = f"{prefix}:{cleanup};reset-invalid-cache={flag}"
    if token not in MONITOR_AUTHORITY_DECISION_TOKENS:
        raise ControlAuthError("invalid Monitor recovery decision token")
    return token


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------


def _warn_factory() -> None:
    print(
        "WARNING: factory Monitor control credentials are active; "
        "rotate both users immediately after first login.",
        file=sys.stderr,
    )


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Manage the Monitor control credential file and role authorization safely.",
        epilog=(
            "Rotation requires a human at a terminal on the management server "
            "by design; it cannot be automated or run unattended."
        ),
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser(
        "monitor-authority-provision",
        help="provision and attest the fixed Monitor cache authority",
    )
    subparsers.add_parser(
        "monitor-authority-attest",
        help="attest the fixed Monitor cache authority without changing it",
    )
    subparsers.add_parser(
        "monitor-authority-recover",
        help="explicitly recover invalid fixed Monitor cache content",
    )
    subparsers.add_parser("monitor-authority-provision-decision", help=argparse.SUPPRESS)
    subparsers.add_parser("monitor-authority-attest-decision", help=argparse.SUPPRESS)
    subparsers.add_parser("monitor-authority-recover-decision", help=argparse.SUPPRESS)
    subparsers.add_parser("ensure", help="initialize only when missing")
    subparsers.add_parser("validate", help="validate the complete state")
    subparsers.add_parser("status", help="print exact machine JSON")
    subparsers.add_parser("migrate", help="migrate legacy cumulus record to admin preserving nvis")
    rotate = subparsers.add_parser("rotate", help="rotate one control user")
    rotate.add_argument(
        "--user",
        required=True,
        choices=USERS,
        help="选择要轮换的 Monitor 控制用户",
    )
    auth_cmd = subparsers.add_parser("authorize", help="evaluate user/method/URI role matrix")
    auth_cmd.add_argument("--user", required=True, help="authenticated Basic username")
    auth_cmd.add_argument("--method", required=True, help="HTTP request method")
    auth_cmd.add_argument("--uri", required=True, help="request URI or CGI SCRIPT_NAME")
    return parser


def _state_word(value: bool | None) -> str:
    if value is None:
        return "unknown"
    return "true" if value else "false"


def _print_transaction_error(kind: str, exc: ControlAuthError) -> None:
    committed = _state_word(getattr(exc, "committed", None))
    durable = _state_word(getattr(exc, "durable", None))
    valid = _state_word(getattr(exc, "valid", None))
    recovery = getattr(exc, "recovery_name", None)
    recovery_text = f" recovery={recovery}" if recovery else ""
    print(
        f"control-auth: {kind}: committed={committed} durable={durable} "
        f"valid={valid}{recovery_text}; validate/status the canonical file "
        "and do not blindly retry",
        file=sys.stderr,
    )


def main(
    argv: Sequence[str] | None = None,
    *,
    auth_path: Path | str = AUTH_FILE,
    required_uid: int = REQUIRED_UID,
    required_gid: int = REQUIRED_GID,
    password_reader: Callable[[str], str] = getpass.getpass,
    runner: Callable[..., object] = subprocess.run,
) -> int:
    args = _parser().parse_args(argv)
    if args.command == "status":
        status_result = status_auth_file(
            auth_path, required_uid=required_uid, required_gid=required_gid
        )
        print(json.dumps(status_result, sort_keys=True, separators=(",", ":")))
        return 0 if status_result["valid"] else 1

    try:
        if args.command in {
            "monitor-authority-provision",
            "monitor-authority-provision-decision",
        }:
            provision_monitor_authority()
            if args.command.endswith("-decision"):
                sys.stdout.write("attest-valid")
                return 0
        elif args.command in {
            "monitor-authority-attest",
            "monitor-authority-attest-decision",
        }:
            attest_monitor_authority()
            if args.command.endswith("-decision"):
                sys.stdout.write("attest-valid")
                return 0
        elif args.command == "monitor-authority-recover":
            recovery = recover_monitor_authority()
            print(json.dumps(recovery, sort_keys=True, separators=(",", ":")))
            return 0 if recovery["restart_allowed"] else 2
        elif args.command == "monitor-authority-recover-decision":
            from io import StringIO

            diagnostics = StringIO()
            with redirect_stderr(diagnostics):
                recovery = recover_monitor_authority()
            sys.stdout.write(
                monitor_authority_recovery_decision(recovery, diagnostics.getvalue())
            )
            return 0
        elif args.command == "ensure":
            ensure_auth_file(auth_path, required_uid=required_uid, required_gid=required_gid)
            result = status_auth_file(
                auth_path, required_uid=required_uid, required_gid=required_gid
            )
            if result["factory_records_active"]:
                _warn_factory()
        elif args.command == "validate":
            validate_auth_file(auth_path, required_uid=required_uid, required_gid=required_gid)
        elif args.command == "migrate":
            migrated = migrate_legacy_auth_file(
                auth_path, required_uid=required_uid, required_gid=required_gid
            )
            print(json.dumps(migrated, sort_keys=True, separators=(",", ":")))
            if migrated["factory_records_active"]:
                users_text = ", ".join(migrated["factory_users"])  # type: ignore[arg-type]
                print(
                    f"WARNING: factory Monitor control credentials remain active for {users_text}; "
                    "rotate immediately.",
                    file=sys.stderr,
                )
        elif args.command == "rotate":
            rotate_auth_file(
                auth_path,
                user=args.user,
                required_uid=required_uid,
                required_gid=required_gid,
                password_reader=password_reader,
                runner=runner,
            )
        elif args.command == "authorize":
            decision = authorize_request(
                remote_user=args.user, method=args.method, uri=args.uri
            )
            print(
                json.dumps(
                    {
                        "allowed": decision.allowed,
                        "http_status": decision.http_status,
                        "reason": decision.reason,
                        "role": decision.role,
                        "user": decision.user,
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                )
            )
            return 0 if decision.allowed else 1
        else:
            raise ControlAuthError("unsupported command")
    except MonitorAuthorityMarkerError as exc:
        if args.command in {
            "monitor-authority-provision-decision",
            "monitor-authority-attest-decision",
        }:
            sys.stdout.write(exc.classification)
            return 0
        print(
            json.dumps(
                {"classification": exc.classification, "valid": False},
                sort_keys=True,
                separators=(",", ":"),
            )
        )
        print(f"control-auth: Monitor authority marker: {exc.classification}", file=sys.stderr)
        return 4
    except ControlAuthCommittedError as exc:
        _print_transaction_error("committed", exc)
        return 2
    except ControlAuthIndeterminateError as exc:
        _print_transaction_error("indeterminate", exc)
        return 3
    except ControlAuthError as exc:
        print(f"control-auth: error: {exc}", file=sys.stderr)
        return 1
    return 0


__all__ = [
    name
    for name in globals()
    if not name.startswith("__")
    and (not name.startswith("_") or name in {"_CANDIDATE_PREFIX", "_RECOVERY_PREFIX", "_parser"})
]
