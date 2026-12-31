#!/usr/bin/env python3
"""Create a bounded, redacted support bundle for the ZTP management stack.

The collector is deliberately read-only.  It never invokes load, monitor,
backup, DHCP release, ZTP, reset, apply/save, service start/stop, or a command
provided by the caller.  Optional switch access uses a fixed probe, BatchMode
SSH and inventory/report identity checks before any device evidence is saved.
"""

from __future__ import annotations

import argparse
from contextlib import contextmanager
import csv
import datetime as dt
import hashlib
import ipaddress
import json
import os
from pathlib import Path, PurePosixPath
import re
import resource
import selectors
import shlex
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
from typing import Any, Iterable, Optional
from urllib.parse import urlsplit, urlunsplit

try:
    import yaml  # type: ignore
except ImportError:  # pragma: no cover - production load installs PyYAML
    yaml = None


ROOT = Path(__file__).resolve().parents[1]
DAY0_ROOT = ROOT / "DAY0-Prepare"
HTTP_ROOT = ROOT
TOOLS_DIR = ROOT / "tools"
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))
if str(ROOT) not in sys.path:   # M4 by package name (P3b :162; v3.1.7 H10a-O9 (a))
    sys.path.insert(0, str(ROOT))
from tools.device_identity import normalize_sn, same_device, short_key  # noqa: E402
import tools.cli_args as cli_args  # noqa: E402
import tools.devices_csv as devices_csv  # noqa: E402
import tools.hostname_ranges as hostname_ranges  # noqa: E402
from ztp_service_runtime import (  # noqa: E402
    RUNTIME_BACKEND_ENV,
    RuntimeContractError,
    ServiceRuntimeBackend,
    runtime_backend_from_environment,
)
import operator_identity  # noqa: E402  (standard library only at import time)
DEFAULT_OUTPUT_ROOT = Path("/var/tmp/ztp-diagnostics")
SCHEMA_VERSION = 1
MAX_COMMAND_BYTES = 8 * 1024 * 1024
MAX_MEMBER_BYTES = 16 * 1024 * 1024
MAX_TOTAL_BYTES = 256 * 1024 * 1024
MAX_MEMBERS = 4096
MAX_ARCHIVES = 12
MAX_HOSTS = 32
COMMAND_TIMEOUT = 20
REMOTE_TIMEOUT = 45

SAFE_PROJECT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
SAFE_HOSTNAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$")
# Never diagnostic SSH targets: eth_jump is transport only; server/server_mgmt
# are management servers; server_ufm is a UFM appliance (owner 2026-10-19..22).
NON_SWITCH_TYPES = frozenset({"eth_jump", "server", "server_mgmt", "server_ufm", "server_bcm", "server_minerva"})
SENSITIVE_KEY = re.compile(
    r"(?:^|[_-])(?:password|passwd|passphrase|hashed[_-]?password|secret|token|"
    r"credential|private[_-]?key|shared[_-]?key|preshared[_-]?key|psk|"
    r"auth(?:entication)?[_-]?(?:key|token|secret)|api[_-]?key)(?:$|[_-])",
    re.IGNORECASE,
)
SENSITIVE_COMPACT_KEY_SUFFIXES = (
    "password", "passwd", "passphrase", "hashedpassword", "secret", "token",
    "credential", "privatekey", "sharedkey", "presharedkey", "psk",
    "authenticationkey", "authenticationtoken", "authenticationsecret",
    "authkey", "authtoken", "authsecret", "apikey",
)
PASSWORD_HASH = re.compile(r"\$(?:1|2[abxy]?|5|6|y)\$[^\s\"']+")
PRIVATE_PEM = re.compile(
    r"-----BEGIN [^-\r\n]*PRIVATE KEY-----.*?"
    r"-----END [^-\r\n]*PRIVATE KEY-----",
    re.DOTALL,
)
AUTHORIZATION = re.compile(
    r"(?im)^(\s*(?:authorization|proxy-authorization)\s*:\s*)\S+.*$"
)
AUTHORIZATION_VALUE = re.compile(
    r"(?i)([\"']?(?:authorization|proxy-authorization)[\"']?\s*:\s*[\"']?)"
    r"(?:Basic|Bearer)\s+[^\s,;\]}\"']+"
)
SECRET_ASSIGNMENT = re.compile(
    r"(?im)^(?P<prefix>\s*(?:password|passwd|passphrase|hashed[-_ ]?password|"
    r"secret|token|credential|private[-_ ]?key|shared[-_ ]?key|"
    r"preshared[-_ ]?key|auth[-_ ]?key|api[-_ ]?key)\s*[:=]\s*).*$"
)
INLINE_SECRET_ASSIGNMENT = re.compile(
    r"(?i)([\"']?(?:password|passwd|passphrase|hashed[-_ ]?password|secret|"
    r"token|credential|private[-_ ]?key|shared[-_ ]?key|preshared[-_ ]?key|"
    r"auth[-_ ]?key|api[-_. ]?key)[\"']?\s*[:=]\s*)"
    r"(?:\"[^\"\r\n]*\"|'[^'\r\n]*'|[^\s,;\]}]+)"
)
DHCP_SECRET_DIRECTIVE = re.compile(
    r"(?i)(?<![-_A-Za-z0-9])((?:secret|key-secret)[ \t]+)"
    r"(?![:=])(?:\"[^\"\r\n]*\"|'[^'\r\n]*')"
)
DHCP_KEY_SECRET_UNQUOTED = re.compile(
    r"(?i)(?<![-_A-Za-z0-9])(key-secret[ \t]+)(?![:=])[^\s;{}]+"
)
APACHE_SETENV = re.compile(
    r"(?im)^(?P<prefix>[ \t]*SetEnv[ \t]+)(?P<body>[^\n]*)$"
)
APACHE_SETENV_KEYWORD = re.compile(
    r"(?i)^(?P<indent>[ \t]*)SetEnv(?=$|[ \t=])"
)
APACHE_SETENV_BODY = re.compile(
    r"^(?P<name>[^ \t=]+)(?P<separator>[ \t]+|=)(?P<value>.*)$"
)
BENIGN_APACHE_SETENV_LINE = "SetEnv CONTROL_REQUIRE_AUTH 1"
BENIGN_APACHE_PORT_LINE = re.compile(
    r"^SetEnv CONTROL_SERVICE_PORT (?:[1-9][0-9]{0,4})$"
)
SENSITIVE_AUTHORIZATION_KEYS = frozenset({
    "authorization", "proxy-authorization", "proxyauthorization",
})
SNMP_COMMUNITY_VALUE = re.compile(
    r"(?i)(\bsnmp(?:-server)?\s+community\s+)\S+"
)
HTTP_URL = re.compile(r"(?i)https?://[^\s\"'<>]+")
SSH_PUBLIC_LINE = re.compile(
    r"(?m)^\s*(?:ssh-(?:rsa|ed25519)|ecdsa-[^\s]+)\s+[A-Za-z0-9+/=]+(?:\s+.*)?$"
)
SSH_PUBLIC_VALUE = re.compile(
    r"(?i)\b(ssh-(?:rsa|ed25519)|ecdsa-[^\s]+)\s+"
    r"[A-Za-z0-9+/=]{20,}[^\r\n\"']*"
)
CONTROL_CHARS = re.compile(
    "[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u202a-\u202e\u2066-\u2069]"
)


class DiagnosticError(RuntimeError):
    pass


_DIRECTORY_FLAGS = (
    os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
)


def _open_directory_at(parent_fd: int, name: str) -> int:
    descriptor = os.open(name, _DIRECTORY_FLAGS, dir_fd=parent_fd)
    info = os.fstat(descriptor)
    if not stat.S_ISDIR(info.st_mode):
        os.close(descriptor)
        raise DiagnosticError(f"output component is not a directory: {name}")
    return descriptor


def _remove_directory_contents(descriptor: int) -> None:
    """Clean private staging by inode, never by a possibly rebound path."""
    for name in os.listdir(descriptor):
        info = os.stat(name, dir_fd=descriptor, follow_symlinks=False)
        if stat.S_ISDIR(info.st_mode):
            child = _open_directory_at(descriptor, name)
            try:
                _remove_directory_contents(child)
            finally:
                os.close(child)
            os.rmdir(name, dir_fd=descriptor)
        else:
            os.unlink(name, dir_fd=descriptor)


class BoundOutputDirectory:
    """A directory capability: display paths are never used for output I/O."""

    def __init__(self, path: Path, descriptor: int):
        self.path = path
        self.fd = descriptor

    def __enter__(self) -> "BoundOutputDirectory":
        return self

    def __exit__(self, _type: Any, _value: Any, _traceback: Any) -> None:
        os.close(self.fd)

    def __truediv__(self, name: str) -> Path:
        # Human-readable compatibility only. The CLI never writes via this path.
        return self.path / name

    def assert_name_bound(self) -> None:
        try:
            current = os.stat(self.path, follow_symlinks=False)
        except OSError as exc:
            raise DiagnosticError("diagnostic output directory name was rebound") from exc
        bound = os.fstat(self.fd)
        if (
            not stat.S_ISDIR(current.st_mode)
            or (current.st_dev, current.st_ino) != (bound.st_dev, bound.st_ino)
        ):
            raise DiagnosticError("diagnostic output directory name was rebound")


@contextmanager
def _private_bound_child(parent: BoundOutputDirectory, name: Optional[str] = None):
    if name is None:
        for _attempt in range(16):
            candidate = ".collect." + os.urandom(16).hex()
            try:
                os.mkdir(candidate, 0o700, dir_fd=parent.fd)
                name = candidate
                break
            except FileExistsError:
                continue
        else:
            raise DiagnosticError("cannot reserve a private diagnostic directory")
    else:
        if not SAFE_HOSTNAME.fullmatch(name):
            raise DiagnosticError("unsafe diagnostic staging name")
        os.mkdir(name, 0o700, dir_fd=parent.fd)
    try:
        descriptor = _open_directory_at(parent.fd, name)
        info = os.fstat(descriptor)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077:
            os.close(descriptor)
            raise DiagnosticError("private diagnostic directory has unsafe owner/mode")
        child = BoundOutputDirectory(parent.path / name, descriptor)
        try:
            yield child
        finally:
            try:
                _remove_directory_contents(descriptor)
            finally:
                os.close(descriptor)
    finally:
        os.rmdir(name, dir_fd=parent.fd)


def is_within(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def safe_component(value: str) -> str:
    value = str(value or "")
    if SAFE_HOSTNAME.fullmatch(value):
        return value
    return "item-" + hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]


def safe_relative(value: str) -> PurePosixPath:
    lexical_parts = str(value).split("/")
    relative = PurePosixPath(value)
    if (
        relative.is_absolute()
        or not relative.parts
        or any(part in {"", ".", ".."} for part in lexical_parts)
    ):
        raise DiagnosticError(f"unsafe bundle member path: {value!r}")
    return relative


def sanitize_url(value: str) -> str:
    """Return a fixed-shape, credential-free rendering of one HTTP(S) URL."""
    try:
        parsed = urlsplit(value)
        if parsed.scheme.casefold() not in {"http", "https"}:
            raise ValueError("unsupported URL scheme")
        hostname = parsed.hostname
        port = parsed.port
        if not hostname:
            raise ValueError("URL has no hostname")
        host_port = parsed.netloc.rsplit("@", 1)[-1]
        if port is None and host_port.endswith(":"):
            raise ValueError("empty URL port")
        if parsed.username is not None:
            host_port = "%3Credacted%3Auserinfo%3E@" + host_port
        query = ""
        if parsed.query or "?" in value:
            components = []
            for component in parsed.query.split("&"):
                key = component.split("=", 1)[0]
                components.append(key + "=%3Credacted%3Aquery-value%3E")
            query = "&".join(components)
        fragment = "%3Credacted%3Afragment%3E" if parsed.fragment else ""
        return urlunsplit((parsed.scheme, host_port, parsed.path, query, fragment))
    except (UnicodeError, ValueError):
        return "<redacted:url>"


def sanitize_urls_to_placeholders(text: str) -> tuple[str, list[tuple[str, str]]]:
    """Redact URLs before generic assignment rules inspect their labels."""
    prefix = "__ZTP_SANITIZED_URL_PLACEHOLDER_"
    while prefix in text:
        prefix += "_"
    sanitized_urls: list[tuple[str, str]] = []

    def replace(match: re.Match[str]) -> str:
        placeholder = f"{prefix}{len(sanitized_urls)}__"
        sanitized_urls.append((placeholder, sanitize_url(match.group(0))))
        return placeholder

    return HTTP_URL.sub(replace, text), sanitized_urls


def sanitize_text(text: str) -> str:
    """Best-effort fallback for logs and command output (never raw configs)."""
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text, sanitized_urls = sanitize_urls_to_placeholders(text)
    text = "\n".join(redact_apache_setenv_line(line) for line in text.split("\n"))
    text = CONTROL_CHARS.sub("", text)
    text = PRIVATE_PEM.sub("<redacted:private-key>", text)
    text = AUTHORIZATION.sub(r"\1<redacted:authorization>", text)
    text = AUTHORIZATION_VALUE.sub(r"\1<redacted:authorization>", text)
    text = SECRET_ASSIGNMENT.sub(
        lambda match: (
            match.group(0)
            if "__ZTP_SANITIZED_URL_PLACEHOLDER_" in match.group(0)
            else match.group("prefix") + "<redacted:secret>"
        ),
        text,
    )
    text = INLINE_SECRET_ASSIGNMENT.sub(
        lambda match: (
            match.group(0)
            if "__ZTP_SANITIZED_URL_PLACEHOLDER_" in match.group(0)
            else match.group(1) + "<redacted:secret>"
        ),
        text,
    )
    text = DHCP_SECRET_DIRECTIVE.sub(r"\1<redacted:secret>", text)
    text = DHCP_KEY_SECRET_UNQUOTED.sub(r"\1<redacted:secret>", text)
    text = SNMP_COMMUNITY_VALUE.sub(r"\1<redacted:community>", text)
    text = PASSWORD_HASH.sub("<redacted:password-hash>", text)
    text = SSH_PUBLIC_LINE.sub("<redacted:ssh-public-key>", text)
    text = SSH_PUBLIC_VALUE.sub(r"\1 <redacted:ssh-public-key>", text)
    for placeholder, sanitized_url in sanitized_urls:
        text = text.replace(placeholder, sanitized_url)
    return text


def redact_scalar(value: Any) -> Any:
    if not isinstance(value, str):
        return value
    return sanitize_text(value)


def redact_apache_setenv_line(line: str) -> str:
    normalized = CONTROL_CHARS.sub("", line)
    match = APACHE_SETENV.fullmatch(normalized)
    if match is None:
        keyword = APACHE_SETENV_KEYWORD.match(normalized)
        if keyword is None:
            return line
        return keyword.group("indent") + "SetEnv <redacted:secret>"
    if line == BENIGN_APACHE_SETENV_LINE or (
        BENIGN_APACHE_PORT_LINE.fullmatch(line) is not None
        and 1 <= int(line.rsplit(" ", 1)[1]) <= 65535
    ):
        return line
    body = APACHE_SETENV_BODY.fullmatch(match.group("body"))
    if body is None:
        return match.group("prefix") + "<redacted:secret>"
    return (
        match.group("prefix")
        + body.group("name")
        + body.group("separator")
        + "<redacted:secret>"
    )


def is_sensitive_key(name: str) -> bool:
    lowered = re.sub(r"[^a-z0-9]+", "-", str(name).casefold()).strip("-")
    if lowered in SENSITIVE_AUTHORIZATION_KEYS:
        return True
    if SENSITIVE_KEY.search(lowered):
        return True
    compact = re.sub(r"[^a-z0-9]+", "", lowered)
    return any(compact.endswith(suffix) for suffix in SENSITIVE_COMPACT_KEY_SUFFIXES)


def redact_object(value: Any, *, parent_key: str = "") -> Any:
    if isinstance(value, dict):
        result = {}
        snmp_context = "snmp" in parent_key.casefold()
        for key, child in value.items():
            name = str(key)
            lowered = name.casefold().replace(" ", "-")
            sensitive = is_sensitive_key(name)
            # SNMP communities are credentials; BGP route communities are not.
            if lowered in {"community", "communities"} and snmp_context:
                sensitive = True
            if "snmp" in lowered and "communit" in lowered:
                sensitive = True
            if sensitive:
                result[key] = "<redacted:secret>"
            else:
                result[key] = redact_object(
                    child, parent_key=f"{parent_key}.{name}" if parent_key else name
                )
        return result
    if isinstance(value, list):
        return [redact_object(item, parent_key=parent_key) for item in value]
    return redact_scalar(value)


def structured_redaction(
    data: bytes, suffix: str, *, require_container: bool = False,
) -> tuple[Optional[bytes], str]:
    """Return redacted bytes or fail closed for an unparseable config."""
    text = data.decode("utf-8", errors="strict")
    suffix = suffix.casefold()
    try:
        if suffix == ".json":
            parsed = json.loads(text)
            rendered = json.dumps(
                redact_object(parsed), ensure_ascii=False, indent=2, sort_keys=True
            ) + "\n"
        elif suffix in {".yaml", ".yml"}:
            if yaml is None:
                raise ValueError("PyYAML is unavailable")
            parsed = yaml.safe_load(text)
            if require_container and not isinstance(parsed, (dict, list)):
                raise ValueError("expected a YAML mapping or list")
            rendered = yaml.safe_dump(
                redact_object(parsed), allow_unicode=True, sort_keys=False
            )
        elif suffix == ".csv":
            import io
            rows = list(csv.reader(io.StringIO(text)))
            if not rows:
                raise ValueError("empty CSV")
            header = rows[0]
            sensitive_columns = {
                index for index, name in enumerate(header)
                if SENSITIVE_KEY.search(str(name).casefold().replace(" ", "-"))
            }
            output = []
            for row_index, row in enumerate(rows):
                if row_index:
                    row = [
                        "<redacted:secret>"
                        if index in sensitive_columns
                        else sanitize_text(cell)
                        for index, cell in enumerate(row)
                    ]
                output.append(row)
            buffer = io.StringIO()
            writer = csv.writer(buffer, lineterminator="\n")
            writer.writerows(output)
            rendered = buffer.getvalue()
        else:
            raise ValueError(f"unsupported structured suffix: {suffix}")
    except (UnicodeDecodeError, ValueError, TypeError, json.JSONDecodeError) as exc:
        return None, str(exc)
    except Exception as exc:  # PyYAML parser exceptions vary by version
        return None, str(exc)
    # Every scalar has already been sanitized before serialization. Running
    # text regexes after json/yaml/csv rendering could consume structural
    # quotes or delimiters and produce an invalid redacted document.
    return rendered.encode("utf-8"), ""


def _preexec_no_core() -> None:
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def _kill_bounded_process(process: subprocess.Popen[bytes]) -> None:
    try:
        os.killpg(process.pid, signal.SIGKILL)
        return
    except ProcessLookupError:
        return
    except PermissionError:
        pass
    try:
        process.kill()
    except (OSError, ProcessLookupError):
        pass


def run_bounded_command(
    argv: Iterable[str], *, timeout: int = COMMAND_TIMEOUT,
    max_bytes: int = MAX_COMMAND_BYTES,
) -> dict[str, Any]:
    """Run one fixed argv without a shell and cap time/output in memory."""
    arguments = [str(item) for item in argv]
    if not arguments:
        raise DiagnosticError("empty command")
    executable = shutil.which(arguments[0])
    if not executable:
        return {
            "argv": arguments, "returncode": 127, "duration_ms": 0,
            "timed_out": False, "truncated": False,
            "output": f"command not found: {arguments[0]}\n",
        }
    arguments[0] = executable
    env = {
        "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
        "LC_ALL": "C", "LANG": "C", "TZ": "UTC",
        "HOME": "/root" if os.geteuid() == 0 else str(Path.home()),
    }
    started = time.monotonic()
    process = subprocess.Popen(
        arguments, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, shell=False, env=env,
        start_new_session=True, preexec_fn=_preexec_no_core,
    )
    assert process.stdout is not None
    selector = selectors.DefaultSelector()
    selector.register(process.stdout, selectors.EVENT_READ)
    chunks: list[bytes] = []
    total = 0
    timed_out = False
    truncated = False
    deadline = started + max(1, timeout)
    while True:
        if time.monotonic() >= deadline and process.poll() is None:
            timed_out = True
            _kill_bounded_process(process)
        events = selector.select(0.1)
        for key, _mask in events:
            chunk = os.read(key.fd, 65536)
            if not chunk:
                selector.unregister(key.fileobj)
                continue
            remaining = max_bytes - total
            if remaining > 0:
                chunks.append(chunk[:remaining])
                total += min(len(chunk), remaining)
            if len(chunk) > remaining or total >= max_bytes:
                truncated = True
                if process.poll() is None:
                    _kill_bounded_process(process)
        if process.poll() is not None and not selector.get_map():
            break
        if process.poll() is not None and not events:
            # Drain one final read after process exit.
            try:
                chunk = os.read(process.stdout.fileno(), 65536)
            except OSError:
                chunk = b""
            if chunk:
                remaining = max_bytes - total
                chunks.append(chunk[:max(remaining, 0)])
                total += min(len(chunk), max(remaining, 0))
                truncated = truncated or len(chunk) > remaining
            else:
                try:
                    selector.unregister(process.stdout)
                except (KeyError, ValueError):
                    pass
    selector.close()
    returncode = process.wait()
    process.stdout.close()
    return {
        "argv": arguments, "returncode": returncode,
        "duration_ms": int((time.monotonic() - started) * 1000),
        "timed_out": timed_out, "truncated": truncated,
        "output": b"".join(chunks).decode("utf-8", errors="replace"),
    }


class BundleBuilder:
    def __init__(self, staging: Path | BoundOutputDirectory, artifact_id: str):
        self._staging_fd = (
            staging.fd if isinstance(staging, BoundOutputDirectory) else None
        )
        self.staging = staging.path if isinstance(staging, BoundOutputDirectory) else staging
        self.artifact_id = artifact_id
        self.entries: list[dict[str, Any]] = []
        self.commands: list[dict[str, Any]] = []
        self.warnings: list[str] = []
        self.total_bytes = 0
        if self._staging_fd is None:
            self.staging.mkdir(parents=True, exist_ok=True)
            os.chmod(self.staging, 0o700)

    def warn(self, message: str) -> None:
        self.warnings.append(str(message))

    def write(self, relative: str, data: bytes, *, source: str,
              redacted: bool = True) -> None:
        member = safe_relative(relative)
        if len(data) > MAX_MEMBER_BYTES:
            self.warn(f"omitted oversized member {relative}: {len(data)} bytes")
            return
        if len(self.entries) >= MAX_MEMBERS:
            raise DiagnosticError("bundle member limit exceeded")
        if self.total_bytes + len(data) > MAX_TOTAL_BYTES:
            raise DiagnosticError("bundle uncompressed size limit exceeded")
        if self._staging_fd is None:
            destination = self.staging.joinpath(*member.parts)
            destination.parent.mkdir(parents=True, exist_ok=True)
            os.chmod(destination.parent, 0o700)
            descriptor = os.open(
                destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600
            )
        else:
            parent_fd = os.dup(self._staging_fd)
            try:
                for part in member.parts[:-1]:
                    try:
                        os.mkdir(part, 0o700, dir_fd=parent_fd)
                    except FileExistsError:
                        pass
                    child_fd = _open_directory_at(parent_fd, part)
                    info = os.fstat(child_fd)
                    if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077:
                        os.close(child_fd)
                        raise DiagnosticError("bundle member parent has unsafe owner/mode")
                    os.close(parent_fd)
                    parent_fd = child_fd
                descriptor = os.open(
                    member.parts[-1],
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                    0o600, dir_fd=parent_fd,
                )
            finally:
                os.close(parent_fd)
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                os.close(descriptor)
                raise DiagnosticError("bundle member is not a private regular file")
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        self.total_bytes += len(data)
        self.entries.append({
            "path": member.as_posix(), "source": source,
            "size": len(data), "sha256": sha256_bytes(data),
            "redacted": bool(redacted), "status": "collected",
        })

    def write_json(self, relative: str, value: Any, *, source: str) -> None:
        data = (
            json.dumps(redact_object(value), ensure_ascii=False, indent=2,
                       sort_keys=True) + "\n"
        ).encode("utf-8")
        self.write(relative, data, source=source, redacted=True)

    def omission(self, relative: str, *, source: str, reason: str,
                 size: int = 0, digest: str = "") -> None:
        self.write_json(relative + ".omitted.json", {
            "status": "omitted", "reason": reason,
            "source": source, "source_size": size,
            "source_sha256": digest,
        }, source=source)
        self.warn(f"{source}: {reason}")

    def capture_command(self, command_id: str, argv: Iterable[str],
                        *, timeout: int = COMMAND_TIMEOUT) -> dict[str, Any]:
        result = run_bounded_command(argv, timeout=timeout)
        metadata = {key: value for key, value in result.items() if key != "output"}
        metadata["command_id"] = command_id
        self.commands.append(metadata)
        header = json.dumps(metadata, ensure_ascii=False, sort_keys=True)
        body = header + "\n\n" + sanitize_text(result["output"])
        self.write(
            f"server/commands/{safe_component(command_id)}.txt",
            body.encode("utf-8"), source=f"command:{command_id}", redacted=True,
        )
        if result["returncode"] != 0 or result["timed_out"]:
            self.warn(
                f"command {command_id} rc={result['returncode']}"
                + (" timeout" if result["timed_out"] else "")
            )
        return result

    def finalize(self, metadata: dict[str, Any]) -> None:
        summary = [
            "# ZTP diagnostic support bundle", "",
            "Classification: INTERNAL / TOPOLOGY", "",
            "This bundle is read-only and redacted. It still contains device ",
            "hostnames, IP/MAC addresses, topology, versions and operational logs.",
            "Review it before sharing outside the support boundary.", "",
            f"Artifact: {self.artifact_id}",
            f"Project: {metadata.get('project', '')}",
            f"Scope: {metadata.get('scope', '')}",
            f"Partial: {'yes' if self.warnings else 'no'}", "",
            "Raw private keys, authorized_keys, known_hosts, environment, shell ",
            "history and unredacted manual/preflight evidence are never collected.",
            "Sanitized text converts CRLF and lone CR to LF.",
        ]
        if self.warnings:
            summary.extend(["", "## Warnings", ""])
            summary.extend(f"- {sanitize_text(item)}" for item in self.warnings)
        self.write(
            "README.txt", ("\n".join(summary) + "\n").encode("utf-8"),
            source="collector", redacted=True,
        )
        manifest = {
            "schema": SCHEMA_VERSION, "artifact_id": self.artifact_id,
            **metadata, "partial": bool(self.warnings),
            "warnings": self.warnings, "commands": self.commands,
            "entries": list(self.entries),
            "text_normalization": {
                "applies_to": "sanitized_text_members",
                "line_endings": "LF",
                "source_line_endings_preserved": False,
            },
            "limits": {
                "member_bytes": MAX_MEMBER_BYTES,
                "total_bytes": MAX_TOTAL_BYTES,
                "members": MAX_MEMBERS,
            },
        }
        self.write_json("manifest.json", manifest, source="collector")


def read_regular_file(
    path: Path, *, allowed_roots: Iterable[Path], max_bytes: int,
    tail: bool = False,
) -> tuple[bytes, dict[str, Any]]:
    resolved = path.resolve(strict=True)
    roots = []
    for root in allowed_roots:
        try:
            roots.append(root.resolve(strict=True))
        except OSError:
            continue
    if not roots:
        raise DiagnosticError("no allowlisted source root is available")
    if not any(is_within(resolved, root) for root in roots):
        raise DiagnosticError(f"source escapes allowlisted roots: {path}")
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(resolved, flags)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise DiagnosticError(f"source is not a regular file: {path}")
        if info.st_nlink > 1:
            raise DiagnosticError(f"source is hard-linked: {path}")
        size = info.st_size
        truncated = size > max_bytes
        if truncated and not tail:
            raise DiagnosticError(f"source exceeds {max_bytes} bytes: {path}")
        if tail and truncated:
            os.lseek(descriptor, -max_bytes, os.SEEK_END)
        chunks = []
        remaining = min(size, max_bytes)
        while remaining > 0:
            chunk = os.read(descriptor, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
        after = os.fstat(descriptor)
        if (after.st_dev, after.st_ino, after.st_size) != (
            info.st_dev, info.st_ino, info.st_size
        ):
            raise DiagnosticError(f"source changed while reading: {path}")
        return data, {
            "resolved": str(resolved), "size": size,
            "mtime": dt.datetime.fromtimestamp(
                info.st_mtime, tz=dt.timezone.utc
            ).isoformat(timespec="seconds"),
            "truncated": truncated,
        }
    finally:
        os.close(descriptor)


def capture_file(
    builder: BundleBuilder, source: Path, relative: str, *,
    allowed_roots: Iterable[Path], structured: bool = False,
    tail: bool = False, max_bytes: int = MAX_MEMBER_BYTES,
) -> None:
    try:
        data, metadata = read_regular_file(
            source, allowed_roots=allowed_roots,
            max_bytes=max_bytes, tail=tail,
        )
    except (OSError, DiagnosticError) as exc:
        builder.warn(f"{source}: {exc}")
        return
    if structured:
        redacted, error = structured_redaction(data, source.suffix)
        if redacted is None:
            builder.omission(
                relative, source=str(source),
                reason="omitted_unparseable_sensitive_config: " + error,
                size=metadata["size"], digest=sha256_bytes(data),
            )
            return
        data = redacted
    else:
        data = sanitize_text(data.decode("utf-8", errors="replace")).encode("utf-8")
    if metadata["truncated"]:
        data = (
            f"[collector] source tail truncated from {metadata['size']} bytes\n"
        ).encode("utf-8") + data
    builder.write(relative, data, source=str(source), redacted=True)


def path_state(path: Path) -> dict[str, Any]:
    state_value: dict[str, Any] = {"path": str(path)}
    try:
        info = path.lstat()
    except OSError as exc:
        state_value.update({"exists": False, "error": str(exc)})
        return state_value
    state_value.update({
        "exists": True, "mode": oct(stat.S_IMODE(info.st_mode)),
        "uid": info.st_uid, "gid": info.st_gid,
        "size": info.st_size, "is_symlink": stat.S_ISLNK(info.st_mode),
    })
    if stat.S_ISLNK(info.st_mode):
        try:
            state_value["link_target"] = os.readlink(path)
            state_value["resolved"] = str(path.resolve(strict=True))
        except OSError as exc:
            state_value["resolve_error"] = str(exc)
    elif stat.S_ISREG(info.st_mode):
        try:
            state_value["sha256"] = sha256_file(path)
        except OSError as exc:
            state_value["hash_error"] = str(exc)
    return state_value


def resolve_project(value: str) -> Path:
    requested = Path(value)
    if not requested.is_absolute():
        if requested.parts and requested.parts[0] == "DAY0-Prepare":
            requested = ROOT / requested
        else:
            requested = DAY0_ROOT / requested
    try:
        project = requested.resolve(strict=True)
        day0 = DAY0_ROOT.resolve(strict=True)
    except OSError as exc:
        raise DiagnosticError(f"project does not exist: {requested}: {exc}") from exc
    if project.parent != day0 or not SAFE_PROJECT.fullmatch(project.name):
        raise DiagnosticError("project must be one direct safe child of DAY0-Prepare")
    if project.name == "template" or not project.is_dir():
        raise DiagnosticError("template/non-directory is not a diagnostic project")
    return project


def prepare_output_root(value: Optional[str]) -> BoundOutputDirectory:
    requested = Path(value) if value else DEFAULT_OUTPUT_ROOT
    if not requested.is_absolute():
        requested = Path.cwd() / requested
    # Resolve platform aliases (notably macOS /var -> /private/var) once,
    # then create and open every canonical component relative to retained FDs.
    # A final symlink is never an accepted output directory.
    try:
        existing = os.stat(requested, follow_symlinks=False)
    except FileNotFoundError:
        existing = None
    if existing is not None and stat.S_ISLNK(existing.st_mode):
        raise DiagnosticError("diagnostic output directory must not be a symlink")
    try:
        canonical = requested.resolve(strict=False)
    except (OSError, RuntimeError) as exc:
        raise DiagnosticError("cannot resolve diagnostic output directory") from exc
    http_root = HTTP_ROOT.resolve(strict=True)
    if is_within(canonical, http_root):
        raise DiagnosticError("diagnostic output must not be inside Apache DocumentRoot")
    http_info = http_root.stat()
    descriptor = os.open("/", _DIRECTORY_FLAGS)
    try:
        for part in canonical.parts[1:]:
            try:
                child_fd = _open_directory_at(descriptor, part)
            except FileNotFoundError:
                try:
                    os.mkdir(part, 0o700, dir_fd=descriptor)
                except FileExistsError:
                    pass
                child_fd = _open_directory_at(descriptor, part)
            os.close(descriptor)
            descriptor = child_fd
            child_info = os.fstat(descriptor)
            if (child_info.st_dev, child_info.st_ino) == (
                http_info.st_dev, http_info.st_ino
            ):
                raise DiagnosticError("diagnostic output enters Apache DocumentRoot")
        info = os.fstat(descriptor)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid():
            raise DiagnosticError("diagnostic output directory has unsafe owner/type")
        if stat.S_IMODE(info.st_mode) & 0o077:
            raise DiagnosticError("diagnostic output directory must be mode 0700")
        result = BoundOutputDirectory(requested, descriptor)
        result.assert_name_bound()
        if is_within(requested.resolve(strict=True), http_root):
            raise DiagnosticError("diagnostic output must not be inside Apache DocumentRoot")
        return result
    except BaseException:
        os.close(descriptor)
        raise


def latest_snapshot(project: Path) -> Optional[Path]:
    latest = project / "99-output-ztp/latest"
    try:
        resolved = latest.resolve(strict=True)
        root = (project / "99-output-ztp").resolve(strict=True)
    except OSError:
        return None
    return resolved if resolved.parent == root and resolved.is_dir() else None


def load_latest_report(project: Path) -> tuple[Optional[Path], dict[str, Any]]:
    snapshot = latest_snapshot(project)
    if snapshot is None:
        return None, {}
    try:
        report = json.loads((snapshot / "report.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return snapshot, {}
    return snapshot, report if isinstance(report, dict) else {}


def runtime_active_project() -> Optional[Path]:
    """Return the project currently wired into the DHCP/ZTP runtime: DAY0-Prepare/activate-project's.

    R-016 §5.1 (R16-06): never the parent of a resolved runtime link -- a project input may link outside the
    project (R-014 第 3 条).  None without a pointer; an invalid pointer raises ActiveProjectPointerError (a
    ValueError).  project_contract is imported here, not at module level: it needs PyYAML, and the collector
    must still start in a broken environment (http dev 2026-11-08); a failed import raises ImportError.
    """
    from project_contract import active_project_dir

    return active_project_dir(ROOT)


def device_in_scope(device: dict[str, Any], scope: str) -> bool:
    is_air = (
        str(device.get("type") or "").casefold() == "air"
        or str(device.get("environment") or "").casefold() == "air"
    )
    return scope == "all" or (scope == "air" and is_air) or (
        scope == "prod" and not is_air
    )


def _csv_device_fallback_records(project: Path) -> list[dict[str, Any]]:
    csv_path = project / "02-devices_config.csv"
    if not csv_path.is_file():
        return []
    try:
        rows = devices_csv.read_columns(csv_path, strict_config_method=False)
    except Exception:
        return []
    out: list[dict[str, Any]] = []
    for r in rows:
        if r.type in NON_SWITCH_TYPES:
            continue
        out.append({
            "hostname": r.hostname,
            "type": r.type,
            "ip": r.eth0_ip,
            "mac": r.eth0_mac,
            "mac_plain": r.eth0_mac.replace(":", ""),
            "sn": r.sn,
            "unbound_identity": False,
            "identity_pending": not r.has_ztp_identity,
        })
    return out


def select_devices(
    report: dict[str, Any],
    hostnames: list[str],
    scope: str,
    *,
    project: Optional[Path] = None,
    devices_expr: Optional[str] = None,
) -> list[dict[str, Any]]:
    devices = [
        dict(item) for item in report.get("devices", [])
        if isinstance(item, dict)
        and str(item.get("type") or "").strip().casefold() not in NON_SWITCH_TYPES
    ]
    if project is not None:
        csv_rows = _csv_device_fallback_records(project)
        by_skey = {short_key(str(d.get("hostname") or "")): d for d in devices if d.get("hostname")}
        for crow in csv_rows:
            skey = short_key(crow["hostname"])
            if skey in by_skey:
                if crow.get("sn") and not by_skey[skey].get("sn"):
                    by_skey[skey]["sn"] = crow["sn"]
            else:
                devices.append(crow)

    scoped_devices = [item for item in devices if device_in_scope(item, scope)]
    if devices_expr:
        try:
            selector = hostname_ranges.parse_selector(devices_expr, option="--devices")
            matched_names = hostname_ranges.select(
                selector, [str(item.get("hostname") or "") for item in scoped_devices if item.get("hostname")],
            )
        except hostname_ranges.SelectorError as exc:
            raise DiagnosticError(str(exc)) from exc
        if len(matched_names) > MAX_HOSTS:
            raise DiagnosticError(f"--devices 最多选择 {MAX_HOSTS} 台交换机（当前匹配 {len(matched_names)} 台）")
        hostnames = list(matched_names)

    selected = []
    for hostname in hostnames:
        if not SAFE_HOSTNAME.fullmatch(hostname):
            raise DiagnosticError(f"unsafe hostname: {hostname!r}")
        matches = [   # I-007 rules 4, 5 (N6): by short name, exactly one
            item for item in scoped_devices
            if same_device(str(item.get("hostname") or ""), hostname)
        ]
        if len(matches) != 1:
            raise DiagnosticError(
                f"hostname {hostname!r} is not unique in current {scope} report"
                f" ({len(matches)} devices with short name {short_key(hostname)!r})"
            )
        selected.append(matches[0])
    return selected


def collect_project_inputs(builder: BundleBuilder, project: Path) -> None:
    for name in ("01-global.yaml", "02-devices_config.csv", "02-dhcp-subnet_config.csv"):
        source = project / name
        capture_file(
            builder, source, f"project/inputs/{name}",
            allowed_roots=[project], structured=True,
        )
    # I-031: the AIR json has one fixed name; an older <workbook>-air.json is not the project's.  It is
    # optional (R-016 §3.4): a project without AIR has none, which is not a collection warning.
    air_json = project / "99-output-p2p/p2p-air.json"
    if os.path.lexists(air_json):
        capture_file(
            builder, air_json, "project/inputs/p2p/p2p-air.json",
            allowed_roots=[project], structured=True,
        )
    capture_file(
        builder, project / "99-output-ztp/current-release.json",
        "project/release/current-release.json", allowed_roots=[project],
        structured=True,
    )


def collect_runtime_files(builder: BundleBuilder, project: Path) -> None:
    roots = [ROOT, project]
    runtime_files = {
        "ztp/config/isc-dhcp-server/dhcpd.conf": "server/dhcp/generated/dhcpd.conf",
        "ztp/config/isc-dhcp-server/dhcpd_eth.hosts": "server/dhcp/generated/dhcpd_eth.hosts",
        "ztp/config/isc-dhcp-server/dhcpd_ib.hosts": "server/dhcp/generated/dhcpd_ib.hosts",
        "ztp/config/isc-dhcp-server/dhcpd_nvl.hosts": "server/dhcp/generated/dhcpd_nvl.hosts",
        "ztp/config/isc-dhcp-server/dhcp-release-manifest.json": "server/dhcp/generated/dhcp-release-manifest.json",
        "ztp/config/isc-dhcp-server/p2p-air.json": "server/dhcp/generated/p2p-air.json",
        "ztp/ztp-bootstrap_oob.sh": "server/apache/runtime/ztp-bootstrap_oob.sh",
        "ztp/ztp-bootstrap_oobofoob.sh": "server/apache/runtime/ztp-bootstrap_oobofoob.sh",
        "ztp/ztp.json": "server/apache/runtime/ztp.json",
        # I-044: setup writes ztp/.setup_manifest; the member name stays for the bundle's readers.
        "ztp/.setup_manifest": "server/apache/runtime/setup-manifest.json",
        ".ztp-prefix-publication.json": "server/apache/runtime/prefix-publication.json",
    }
    for source_text, relative in runtime_files.items():
        source = ROOT / source_text
        capture_file(
            builder, source, relative, allowed_roots=roots,
            structured=source.suffix in {".json", ".yaml", ".yml", ".csv"},
        )

    # I-044 / R-016 §2: which project is active is the pointer's own text; it is recorded, never followed.
    pointer = DAY0_ROOT / "activate-project"
    try:
        pointer_text = os.readlink(pointer)
    except OSError as exc:
        pointer_text = None
        builder.warn(f"{pointer}: {exc}")
    builder.write_json(
        "server/apache/runtime/activate-project.json",
        {"path": "DAY0-Prepare/activate-project", "link_text": pointer_text},
        source="collector:activate-project",
    )

    system_roots = [Path("/etc/dhcp"), Path("/etc/default")]
    for name in ("dhcpd.conf", "dhcpd_eth.hosts", "dhcpd_ib.hosts", "dhcpd_nvl.hosts"):
        capture_file(
            builder, Path("/etc/dhcp") / name, f"server/dhcp/live/{name}",
            allowed_roots=system_roots,
        )
    capture_file(
        builder, Path("/etc/default/isc-dhcp-server"),
        "server/dhcp/live/isc-dhcp-server.default",
        allowed_roots=system_roots,
    )
    capture_file(
        builder, Path("/var/lib/dhcp/dhcpd.leases"),
        "server/dhcp/live/dhcpd.leases", allowed_roots=[Path("/var/lib/dhcp")],
        tail=True, max_bytes=8 * 1024 * 1024,
    )
    for source in sorted(Path("/etc/apache2/sites-enabled").glob("*.conf")):
        capture_file(
            builder, source, f"server/apache/sites/{safe_component(source.name)}",
            allowed_roots=[Path("/etc/apache2")],
        )
    for name in ("access.log", "error.log"):
        capture_file(
            builder, Path("/var/log/apache2") / name,
            f"server/apache/logs/{name}", allowed_roots=[Path("/var/log/apache2")],
            tail=True, max_bytes=8 * 1024 * 1024,
        )

    links = [
        ROOT / "ztp/status", ROOT / "ztp/config/isc-dhcp-server/01-global.yaml",
        ROOT / "ztp/config/isc-dhcp-server/02-devices_config.csv",
        ROOT / "ztp/config/isc-dhcp-server/02-subnet_config.csv",
        ROOT / "ztp/config/cumulus/latest_yaml",
        ROOT / "ztp/config/nvos/latest_yaml",
        project / "99-output-eth/latest", project / "99-output-ib_nvl/latest",
        project / "99-output-ztp/latest",
    ]
    builder.write_json(
        "project/release/path-state.json", [path_state(path) for path in links],
        source="collector:path-state",
    )
    release_links = (
        (
            "server/runtime-release/cumulus",
            ROOT / "ztp/config/cumulus/latest_yaml",
        ),
        (
            "server/runtime-release/nvos",
            ROOT / "ztp/config/nvos/latest_yaml",
        ),
        ("project/release/cumulus", project / "99-output-eth/latest"),
        ("project/release/nvos", project / "99-output-ib_nvl/latest"),
    )
    for relative_base, path in release_links:
        try:
            release = path.resolve(strict=True)
        except OSError as exc:
            builder.warn(f"{path}: {exc}")
            continue
        if not is_within(release, ROOT.resolve(strict=True)):
            builder.warn(f"{path}: release escapes DocumentRoot")
            continue
        for name in ("release-manifest.json", ".published-complete"):
            capture_file(
                builder, release / name,
                f"{relative_base}/{name}",
                allowed_roots=[ROOT, project], structured=name.endswith(".json"),
            )


def collect_selected_published_configs(
    builder: BundleBuilder, selected: list[dict[str, Any]], project: Path,
) -> None:
    for device in selected:
        hostname = str(device.get("hostname") or "")
        device_type = str(device.get("type") or "").casefold()
        platform = "nvos" if device_type in {"ib", "nvl"} else "cumulus"
        latest = project / (
            "99-output-ib_nvl/latest" if platform == "nvos"
            else "99-output-eth/latest"
        )
        try:
            release = latest.resolve(strict=True)
        except OSError as exc:
            builder.warn(f"{hostname}: {platform} latest unavailable: {exc}")
            continue
        if not (is_within(release, ROOT.resolve(strict=True)) and release.is_dir()):
            builder.warn(f"{hostname}: unsafe {platform} release path")
            continue
        base = f"devices/{safe_component(hostname)}/published"
        capture_file(
            builder, release / f"{hostname}.yaml", base + "/latest.yaml",
            allowed_roots=[ROOT, project], structured=True,
        )
        identities = device.get("identity_macs")
        mac_values = []
        if isinstance(identities, dict):
            mac_values.extend(normalize_mac(str(value)) for value in identities.values())
        mac_values.append(normalize_mac(str(device.get("mac") or device.get("mac_plain") or "")))
        states = [path_state(release / f"{mac}.yaml") for mac in dict.fromkeys(mac_values) if mac]
        builder.write_json(base + "/mac-link-state.json", states, source="collector:path-state")


def collect_selected_operation_metadata(
    builder: BundleBuilder, project: Path, hostnames: list[str],
) -> None:
    if not hostnames:
        return
    output_root = project / "99-output-ztp"
    for kind in ("manual-trigger", "manual-reset"):
        base = output_root / kind
        if not base.is_dir() or base.is_symlink():
            continue
        candidates = []
        for result_path in base.glob("*/*/result.json"):
            if result_path.is_symlink() or not result_path.is_file():
                continue
            try:
                value = json.loads(result_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            if not isinstance(value, dict) or str(value.get("hostname") or "") not in hostnames:
                continue
            candidates.append((result_path.stat().st_mtime, result_path.parent, value))
        for index, (_mtime, directory, result) in enumerate(
            sorted(candidates, reverse=True)[: max(3, len(hostnames))]
        ):
            hostname = str(result.get("hostname") or "")
            target = (
                f"devices/{safe_component(hostname)}/operations/"
                f"{safe_component(kind)}-{index}"
            )
            for name in ("result.json", "summary.json", "preflight.json"):
                capture_file(
                    builder, directory / name, f"{target}/{name}",
                    allowed_roots=[project], structured=True,
                )


def collect_monitor_state(
    builder: BundleBuilder, project: Path, snapshot: Optional[Path],
    selected: list[dict[str, Any]],
) -> None:
    if snapshot is not None:
        for name in ("report.json", "report.md", "devices.csv"):
            capture_file(
                builder, snapshot / name, f"monitor/ztp/latest/{name}",
                allowed_roots=[project], structured=Path(name).suffix in {".json", ".csv"},
            )
        for device in selected:
            hostname = str(device.get("hostname") or "")
            builder.write_json(
                f"monitor/ztp/devices/{safe_component(hostname)}/report-row.json",
                device, source="latest-report",
            )
            raw = snapshot / "raw/switches" / safe_component(hostname)
            if raw.is_dir() and not raw.is_symlink():
                for source in sorted(raw.iterdir()):
                    if source.is_file() and not source.is_symlink():
                        destination = (
                            f"monitor/ztp/devices/{safe_component(hostname)}/raw/"
                            f"{safe_component(source.name)}"
                        )
                        if source.name == "failed_yaml.log":
                            try:
                                data, meta = read_regular_file(
                                    source, allowed_roots=[project],
                                    max_bytes=4 * 1024 * 1024,
                                )
                            except (OSError, DiagnosticError) as exc:
                                builder.warn(f"{source}: {exc}")
                                continue
                            text = data.decode("utf-8", errors="replace")
                            body = "\n".join(
                                line for line in text.splitlines()
                                if not line.startswith("__FILE__=")
                            )
                            redacted, error = structured_redaction(
                                body.encode("utf-8"), ".yaml", require_container=True,
                            )
                            if redacted is None:
                                builder.omission(
                                    destination, source=str(source),
                                    reason="unparseable failed YAML: " + error,
                                    size=meta["size"], digest=sha256_bytes(data),
                                )
                            else:
                                builder.write(
                                    destination, redacted, source=str(source), redacted=True,
                                )
                        else:
                            capture_file(
                                builder, source, destination,
                                allowed_roots=[project], tail=True,
                                max_bytes=4 * 1024 * 1024,
                            )

    status_roots = (
        ("ztp-status", ROOT / "ztp/status"),
        ("monitor-status", ROOT / "monitor/status"),
    )
    builder.write_json(
        "monitor/runtime-workers/status-roots.json",
        [path_state(path) for _label, path in status_roots],
        source="collector:path-state",
    )
    for status_label, status_root in status_roots:
        try:
            resolved = status_root.resolve(strict=True)
        except OSError:
            continue
        if not (is_within(resolved, ROOT.resolve(strict=True)) and resolved.is_dir()):
            builder.warn(f"unsafe status root skipped: {status_root}")
            continue
        for source in sorted(resolved.iterdir()):
            name = source.name
            if not source.is_file() or source.is_symlink():
                continue
            if not (
                name.endswith((".json", ".pid", ".control"))
                or name in {
                    "ztp-monitor-background.log", "manual-ztp.log",
                    "switch-collection.log", "generate-monitor.log",
                }
            ):
                continue
            relative = (
                f"monitor/runtime-workers/{status_label}/"
                f"{safe_component(name)}"
            )
            if name == "manual-ztp.log":
                # Keep only diagnostic lines; the CLI can print a full config diff.
                try:
                    data, _meta = read_regular_file(
                        source, allowed_roots=[ROOT], max_bytes=2 * 1024 * 1024,
                        tail=True,
                    )
                except (OSError, DiagnosticError) as exc:
                    builder.warn(f"{source}: {exc}")
                    continue
                lines = []
                for line in data.decode("utf-8", errors="replace").splitlines():
                    if re.search(
                        r"(?:\bERROR\b|\bWARN\b|\bOK\b|failed|success|timeout|"
                        r"operation|trigger|hostname|SSH|DHCP|ZTP)", line, re.I,
                    ):
                        lines.append(line)
                builder.write(
                    relative, (sanitize_text("\n".join(lines)) + "\n").encode("utf-8"),
                    source=str(source), redacted=True,
                )
            else:
                capture_file(
                    builder, source, relative, allowed_roots=[ROOT],
                    structured=source.suffix == ".json", tail=True,
                    max_bytes=4 * 1024 * 1024,
                )
    for source in sorted((project / "99-output-monitor").glob("*/cronjob.log")):
        capture_file(
            builder, source,
            f"monitor/collections/{safe_component(source.parent.name)}-cronjob.log",
            allowed_roots=[project], tail=True, max_bytes=4 * 1024 * 1024,
        )


def _safe_tar_member(member: tarfile.TarInfo) -> bool:
    path = PurePosixPath(member.name)
    return (
        not path.is_absolute() and path.parts
        and all(part not in {"", ".", ".."} for part in path.parts)
        and member.isfile()
        and member.size <= MAX_MEMBER_BYTES
    )


def sanitize_switch_info(text: str) -> str:
    """Remove raw configuration sections while preserving operational state."""
    pieces = re.split(r"(?m)^(?=# Execute Command:)", text)
    kept = []
    for piece in pieces:
        header = piece.splitlines()[0] if piece.splitlines() else ""
        command = header.partition(":")[2].strip().casefold()
        if command and (
            "nv config show" in command
            or "/etc/nvue.d/" in command
            or "/etc/sonic/nvue.d/" in command
        ):
            kept.append(header + "\n[collector] raw configuration section omitted\n")
        else:
            kept.append(piece)
    return sanitize_text("".join(kept))


def collect_switch_archives(
    builder: BundleBuilder, project: Path, hostnames: list[str],
) -> None:
    root = project / "99-output-monitor"
    archives = sorted(
        (path for path in root.rglob("*.tar.gz") if path.is_file() and not path.is_symlink()),
        key=lambda path: path.stat().st_mtime,
        reverse=True,
    )[:MAX_ARCHIVES] if root.is_dir() else []
    listing = []
    for index, archive_path in enumerate(archives):
        try:
            resolved = archive_path.resolve(strict=True)
            if not is_within(resolved, project.resolve(strict=True)):
                raise DiagnosticError("archive escapes project")
            archive_info = {
                "path": str(archive_path.relative_to(project)),
                "size": archive_path.stat().st_size,
                "mtime": dt.datetime.fromtimestamp(
                    archive_path.stat().st_mtime, tz=dt.timezone.utc,
                ).isoformat(timespec="seconds"),
                "sha256": sha256_file(archive_path), "members": [],
            }
            with tarfile.open(archive_path, "r:gz") as archive:
                for member in archive.getmembers():
                    archive_info["members"].append({
                        "name": member.name, "size": member.size,
                        "type": "file" if member.isfile() else "other",
                    })
                    basename = PurePosixPath(member.name).name
                    wanted = basename == "collection.json" or any(
                        basename == f"{hostname}.info" for hostname in hostnames
                    )
                    if not wanted or not _safe_tar_member(member):
                        continue
                    extracted = archive.extractfile(member)
                    if extracted is None:
                        continue
                    data = extracted.read(MAX_MEMBER_BYTES + 1)
                    if len(data) > MAX_MEMBER_BYTES:
                        builder.warn(f"oversized archive member: {archive_path}:{member.name}")
                        continue
                    if basename == "collection.json":
                        redacted, error = structured_redaction(data, ".json")
                        if redacted is None:
                            builder.omission(
                                f"monitor/collections/archive-{index}/collection.json",
                                source=f"{archive_path}:{member.name}",
                                reason="unparseable collection.json: " + error,
                                size=len(data), digest=sha256_bytes(data),
                            )
                            continue
                        data = redacted
                    else:
                        data = sanitize_switch_info(
                            data.decode("utf-8", errors="replace")
                        ).encode("utf-8")
                    builder.write(
                        f"monitor/collections/archive-{index}/{safe_component(basename)}",
                        data, source=f"{archive_path}:{member.name}", redacted=True,
                    )
            listing.append(archive_info)
        except (OSError, tarfile.TarError, DiagnosticError) as exc:
            builder.warn(f"cannot inspect {archive_path}: {exc}")
    builder.write_json(
        "monitor/collections/latest-archives.json", listing,
        source="collector:archive-index",
    )


REMOTE_PROBE = r'''
set +e
printf '__IDENTITY_BEGIN__\n'
printf 'short_host=%s\n' "$(hostname -s 2>/dev/null || hostname 2>/dev/null || true)"
printf 'eth0_mac=%s\n' "$(cat /sys/class/net/eth0/address 2>/dev/null | head -n 1 | tr -d '\r' || true)"
printf 'eth1_mac=%s\n' "$(cat /sys/class/net/eth1/address 2>/dev/null | head -n 1 | tr -d '\r' || true)"
sn_v=$(decode-syseeprom 2>/dev/null | awk '/0x23/ {print $NF; exit}')
[ -n "$sn_v" ] || sn_v=$(nv show platform 2>/dev/null | awk '/serial-number/ {print $NF; exit}')
printf 'sn=%s\n' "$(printf '%s' "$sn_v" | tr -d '\r')"
printf '__IDENTITY_END__\n'
printf '__STATE_BEGIN__\n'
date -Is 2>/dev/null || date
date +%s 2>/dev/null || true
cat /proc/sys/kernel/random/boot_id 2>/dev/null || true
awk '/^btime / {print $2; exit}' /proc/stat 2>/dev/null || true
uptime
uname -a
timedatectl 2>/dev/null || true
nv show platform 2>&1 || true
nv show system version 2>&1 || true
nv show system health 2>&1 || true
ip -br address 2>&1 || true
ip -details link show 2>&1 || true
ip -4 route show table all 2>&1 || true
ip -6 route show table all 2>&1 || true
ip rule show 2>&1 || true
ip vrf show 2>&1 || true
ip neigh show 2>&1 || true
printf '%s\n' '-- /run/ztp.dhcp --'
cat /run/ztp.dhcp 2>/dev/null || cat /var/run/ztp.dhcp 2>/dev/null || true
printf '%s\n' '-- ztp status --'
sudo -n ztp -s 2>&1 || ztp -s 2>&1 || true
printf '%s\n' '-- helpers --'
stat -c '%U:%G %a %s %n' /usr/local/sbin/http-manual-ztp-* 2>/dev/null || true
printf '%s\n' '-- authorized_keys fingerprints --'
ssh-keygen -lf "$HOME/.ssh/authorized_keys" 2>/dev/null || true
printf '%s\n' '-- ifreload --'
sudo -n journalctl -u ifreload-nvue.service --no-pager -n 200 2>/dev/null || true
printf '%s\n' '-- EVPN/MLAG/BGP --'
clagctl 2>&1 || true
nv show evpn multihoming esi 2>&1 || true
nv show router bgp 2>&1 || true
printf '__STATE_END__\n'
printf '__ZTP_LOG_BEGIN__\n'
latest=""
log_dir=/var/lib/nvidia-ztp/logs
log_pointer="$log_dir/latest-log"
pointer_seen=false
pointer_error=""
if [ -e "$log_pointer" ] || [ -L "$log_pointer" ]; then
    pointer_seen=true
    pointer_meta=$(stat -c '%U:%a:%s' -- "$log_pointer" 2>/dev/null || true)
    pointer_size=${pointer_meta##*:}
    if [ -L "$log_pointer" ] || [ ! -f "$log_pointer" ] ||
       [ -z "$pointer_size" ] || [ "$pointer_size" -gt 256 ] 2>/dev/null ||
       [ "${pointer_meta%%:*}" != root ] ||
       [ "${pointer_meta#*:}" = "$pointer_meta" ] ||
       [ "${pointer_meta#*:}" != 644:"$pointer_size" ]; then
        pointer_error=invalid_pointer_metadata
    else
        log_name=$(cat -- "$log_pointer" 2>/dev/null || true)
        case "$log_name" in
            ztp-result.log_*)
                case "$log_name" in */*|*' '*|*'..'*) pointer_error=unsafe_pointer_name ;;
                esac
                ;;
            *) pointer_error=unsafe_pointer_name ;;
        esac
        if [ -z "$pointer_error" ] && [ "$(wc -l < "$log_pointer" 2>/dev/null)" -ne 1 ]; then
            pointer_error=invalid_pointer_lines
        fi
        candidate="$log_dir/$log_name"
        target_meta=$(stat -c '%U:%a' -- "$candidate" 2>/dev/null || true)
        if [ -z "$pointer_error" ] && [ -f "$candidate" ] && [ ! -L "$candidate" ] &&
           [ "$target_meta" = root:644 ]; then
            latest="$candidate"
        elif [ -z "$pointer_error" ]; then
            pointer_error=invalid_pointer_target
        fi
    fi
fi
if [ -z "$latest" ] && [ "$pointer_seen" = false ]; then
    for candidate in $(ls -1t /var/lib/nvidia-ztp/logs/ztp-result.log_* 2>/dev/null); do
        if [ -f "$candidate" ] && [ ! -L "$candidate" ]; then latest="$candidate"; break; fi
    done
fi
if [ -z "$latest" ] && [ "$pointer_seen" = false ]; then
    for candidate in $(ls -1t "$HOME"/ztp-result.log_* 2>/dev/null); do
        if [ -f "$candidate" ] && [ ! -L "$candidate" ]; then latest="$candidate"; break; fi
    done
fi
if [ -n "$pointer_error" ]; then printf 'latest_log_pointer_error=%s\n' "$pointer_error"; fi
if [ -n "$latest" ]; then stat -c 'mtime_epoch=%Y size=%s file=%n' "$latest"; tail -n 1200 -- "$latest"; fi
printf '__ZTP_LOG_END__\n'
printf '__APPLIED_BEGIN__\n'
sudo -n -- /usr/local/sbin/http-manual-ztp-applied-config 2>&1 || true
printf '__APPLIED_END__\n'
printf '__NV_CONFIG_BEGIN__\n'
nv config show 2>&1 || true
printf '__NV_CONFIG_END__\n'
'''


def marker(text: str, name: str) -> str:
    match = re.search(
        rf"__{re.escape(name)}_BEGIN__\n(.*?)__{re.escape(name)}_END__",
        text, re.DOTALL,
    )
    return match.group(1).strip() if match else ""


def normalize_mac(value: str) -> str:
    parts = re.split(r"[:-]", str(value or "").strip())
    if len(parts) == 6 and all(re.fullmatch(r"[0-9A-Fa-f]{1,2}", part) for part in parts):
        return "".join(part.zfill(2) for part in parts).casefold()
    plain = re.sub(r"[^0-9A-Fa-f]", "", str(value or ""))
    return plain.casefold() if len(plain) == 12 else ""


def _device_identity(device: dict[str, Any], address: str) -> tuple[str, str]:
    candidate = device.get("candidate_identity")
    if isinstance(candidate, dict) and address in candidate:
        value = candidate[address]
        if isinstance(value, (list, tuple)) and len(value) == 2:
            return str(value[0]), normalize_mac(str(value[1]))
    identities = device.get("identity_macs")
    if isinstance(identities, dict):
        eth0 = normalize_mac(str(identities.get("eth0") or ""))
        if eth0:
            return "eth0", eth0
    return "eth0", normalize_mac(str(device.get("mac") or device.get("mac_plain") or ""))


def _device_candidates(device: dict[str, Any]) -> list[str]:
    transit = {str(value) for value in device.get("ztp_transport_ips", [])}
    values = [device.get("ip")]
    probe = device.get("ip_probe")
    if isinstance(probe, dict):
        values.extend(probe.get("candidates") or [])
    values.extend(device.get("ssh_ips") or [])
    result = []
    for value in values:
        text = str(value or "").strip()
        try:
            normalized = str(ipaddress.ip_address(text))
        except ValueError:
            continue
        if normalized not in transit and normalized not in result:
            result.append(normalized)
    return result


def redact_authorized_key_fingerprints(text: str) -> str:
    lines = []
    for line in text.splitlines():
        match = re.match(r"^(\d+)\s+(SHA256:[A-Za-z0-9+/=]+).*(\([^()]+\))\s*$", line)
        if match:
            lines.append(f"{match.group(1)} {match.group(2)} {match.group(3)}")
    return "\n".join(lines)


def collect_applied_protocol(builder: BundleBuilder, hostname: str, text: str) -> None:
    base = f"devices/{safe_component(hostname)}/applied"
    if not text.startswith("ZTP_APPLIED_CONFIG_V1\n") or "\n---\n" not in text:
        builder.write(
            base + "/status.txt", sanitize_text(text).encode("utf-8"),
            source="remote:applied-helper", redacted=True,
        )
        return
    header, raw_yaml = text.split("\n---\n", 1)
    receipt = {}
    for line in header.splitlines()[1:]:
        if "=" in line:
            key, value = line.split("=", 1)
            receipt[key] = value
    builder.write_json(base + "/receipt.json", receipt, source="remote:applied-helper")
    redacted, error = structured_redaction(
        raw_yaml.encode("utf-8"), ".yaml", require_container=True,
    )
    if redacted is None:
        builder.omission(
            base + "/last-success.yaml", source="remote:applied-helper",
            reason="unparseable applied YAML: " + error,
            size=len(raw_yaml.encode("utf-8")),
            digest=sha256_bytes(raw_yaml.encode("utf-8")),
        )
    else:
        builder.write(
            base + "/last-success.yaml", redacted,
            source="remote:applied-helper", redacted=True,
        )


def collect_live_device(
    builder: BundleBuilder, device: dict[str, Any], *, identity: Optional[Path],
    known_hosts: Path,
) -> None:
    hostname = str(device.get("hostname") or "")
    if device.get("unbound_identity") or device.get("identity_pending"):
        builder.warn(f"{hostname}: unbound/identity-pending rows are server-evidence only")
        return
    candidates = _device_candidates(device)
    if not candidates:
        builder.warn(f"{hostname}: no canonical SSH candidate")
        return
    device_type = str(device.get("type") or "").casefold()
    user = "admin" if device_type in {"ib", "nvl"} else "cumulus"
    raw_cfg_sn = str(device.get("sn") or "").strip()
    if raw_cfg_sn.casefold() in {"", "na", "n/a", "-"}:
        expected_sn = ""
    else:
        try:
            expected_sn = normalize_sn(raw_cfg_sn, allow_empty=False)
        except ValueError:
            builder.warn(f"{hostname}: invalid expected SN {raw_cfg_sn!r}; live SSH refused")
            return
    attempts = []
    for address in candidates:
        interface, expected_mac = _device_identity(device, address)
        if not expected_mac and not expected_sn:
            builder.warn(f"{hostname}: no expected management MAC or SN; live SSH refused")
            return
        argv = [
            "ssh", "-o", "BatchMode=yes", "-o", "PasswordAuthentication=no",
            "-o", "KbdInteractiveAuthentication=no", "-o", "NumberOfPasswordPrompts=0",
            "-o", "ConnectionAttempts=1", "-o", "ConnectTimeout=8",
            "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={known_hosts}",
        ]
        if identity is not None:
            argv += ["-i", str(identity)]
        argv += [f"{user}@{address}", "sh -c " + shlex.quote(REMOTE_PROBE)]
        result = run_bounded_command(argv, timeout=REMOTE_TIMEOUT)
        identity_text = marker(result["output"], "IDENTITY")
        identity_lines = identity_text.splitlines()
        tagged_keys = ("short_host=", "eth0_mac=", "eth1_mac=", "sn=")
        has_tagged_probe = any(line.startswith(tagged_keys) for line in identity_lines)
        probe_complete = True
        if has_tagged_probe:
            kv_probe: dict[str, str] = {}
            for line in identity_lines:
                if "=" in line:
                    k_part, v_part = line.split("=", 1)
                    k_clean = k_part.strip()
                    if k_clean in {"short_host", "eth0_mac", "eth1_mac", "sn"}:
                        kv_probe[k_clean] = v_part.strip()
            remote_hostname = kv_probe.get("short_host", "")
            remote_macs = {
                "eth0": normalize_mac(kv_probe.get("eth0_mac", "")),
                "eth1": normalize_mac(kv_probe.get("eth1_mac", "")),
            }
            raw_remote_sn = kv_probe.get("sn", "")
        elif len(identity_lines) == 4:
            remote_hostname = identity_lines[0].strip()
            remote_macs = {
                "eth0": normalize_mac(identity_lines[1]),
                "eth1": normalize_mac(identity_lines[2]),
            }
            raw_remote_sn = identity_lines[3].strip()
        else:
            probe_complete = False
            remote_hostname = identity_lines[0].strip() if identity_lines else ""
            remote_macs = {
                "eth0": normalize_mac(identity_lines[1] if len(identity_lines) > 1 else ""),
                "eth1": "",
            }
            raw_remote_sn = ""

        if raw_remote_sn.strip().upper() in {
            "", "NA", "N/A", "NONE", "NULL", "TBD", "UNKNOWN", "DEFAULT",
            "DEFAULT STRING", "TO BE FILLED BY O.E.M.", "NOT SPECIFIED", "UNSPECIFIED", "-",
        }:
            remote_sn = ""
        else:
            try:
                remote_sn = normalize_sn(raw_remote_sn, allow_empty=False)
            except ValueError:
                remote_sn = ""

        exact_host = bool(probe_complete) and same_device(remote_hostname, hostname)
        if expected_mac:
            cand_mac = remote_macs.get(interface) or ""
            exact_mac = bool(probe_complete) and bool(cand_mac) and cand_mac == expected_mac
        else:
            exact_mac = bool(probe_complete)
        if expected_sn:
            exact_sn = bool(probe_complete) and bool(remote_sn) and remote_sn == expected_sn
        else:
            exact_sn = bool(probe_complete)

        rejection_reasons: list[str] = []
        if result["returncode"] != 0:
            rejection_reasons.append(f"ssh_rc={result['returncode']}")
        if not probe_complete:
            rejection_reasons.append("incomplete_identity_probe")
        if not exact_host:
            rejection_reasons.append("hostname_mismatch")
        if expected_mac and not exact_mac:
            rejection_reasons.append("mac_mismatch")
        if expected_sn and not exact_sn:
            rejection_reasons.append("sn_mismatch")

        attempts.append({
            "address": address, "interface": interface,
            "returncode": result["returncode"], "timed_out": result["timed_out"],
            "remote_hostname": remote_hostname,
            "remote_macs": remote_macs,
            "remote_sn": remote_sn,
            "hostname_match": exact_host, "mac_match": exact_mac, "sn_match": exact_sn,
            "rejection_reasons": rejection_reasons,
        })
        if result["returncode"] != 0 or not exact_host or not exact_mac or not exact_sn:
            continue
        base = f"devices/{safe_component(hostname)}"
        state_text = marker(result["output"], "STATE")
        fingerprints = redact_authorized_key_fingerprints(state_text)
        state_text = re.sub(
            r"(?ms)^-- authorized_keys fingerprints --.*?^-- ifreload --$",
            "-- authorized_keys fingerprints --\n" + fingerprints + "\n-- ifreload --",
            state_text,
        )
        builder.write(
            base + "/state.txt", sanitize_text(state_text).encode("utf-8"),
            source="remote:fixed-probe", redacted=True,
        )
        builder.write(
            base + "/ztp-result.log",
            sanitize_text(marker(result["output"], "ZTP_LOG")).encode("utf-8"),
            source="remote:fixed-probe", redacted=True,
        )
        collect_applied_protocol(builder, hostname, marker(result["output"], "APPLIED"))
        config_text = marker(result["output"], "NV_CONFIG")
        redacted, error = structured_redaction(
            config_text.encode("utf-8"), ".yaml", require_container=True,
        )
        if redacted is None:
            builder.omission(
                base + "/nv-config-show.yaml", source="remote:nv-config-show",
                reason="unparseable nv config show: " + error,
                size=len(config_text.encode("utf-8")),
                digest=sha256_bytes(config_text.encode("utf-8")),
            )
        else:
            builder.write(
                base + "/nv-config-show.yaml", redacted,
                source="remote:nv-config-show", redacted=True,
            )
        break
    builder.write_json(
        f"devices/{safe_component(hostname)}/connection-attempts.json",
        attempts, source="remote:identity-gate",
    )
    if not any(
        item["hostname_match"] and item["mac_match"] and item.get("sn_match", True) and item["returncode"] == 0
        for item in attempts
    ):
        builder.warn(f"{hostname}: no SSH candidate passed hostname+MAC/SN identity gates")


def validate_ssh_inputs(identity: Optional[str], known_hosts: str) -> tuple[Optional[Path], Path]:
    identity_source = Path(identity) if identity else None
    known_hosts_source = Path(known_hosts)
    for label, source in (("identity", identity_source), ("known_hosts", known_hosts_source)):
        if source is None:
            continue
        if source.is_symlink():
            raise DiagnosticError(f"{label} must be a regular non-symlink file")
    identity_path = identity_source.resolve(strict=True) if identity_source else None
    known_hosts_path = known_hosts_source.resolve(strict=True)
    for label, path in (("identity", identity_path), ("known_hosts", known_hosts_path)):
        if path is not None and not path.is_file():
            raise DiagnosticError(f"{label} must be a regular non-symlink file")
    return identity_path, known_hosts_path


def collect_public_key_fingerprints(builder: BundleBuilder) -> None:
    for path in sorted((ROOT / "ztp/config/publickey").glob("*.pub")):
        if path.is_symlink() or not path.is_file():
            continue
        result = run_bounded_command(["ssh-keygen", "-lf", str(path)], timeout=5)
        cleaned = redact_authorized_key_fingerprints(result["output"])
        builder.write(
            f"server/keys/{safe_component(path.name)}.fingerprint.txt",
            (cleaned + "\n").encode("utf-8"),
            source="public-key-fingerprint", redacted=True,
        )


def service_runtime_backend() -> ServiceRuntimeBackend:
    try:
        return runtime_backend_from_environment(os.environ)
    except RuntimeContractError as exc:
        raise DiagnosticError(f"invalid service runtime backend: {exc}") from exc


def collect_supervisor_runtime_evidence(
    builder: BundleBuilder, runtime_backend: ServiceRuntimeBackend,
) -> None:
    """Capture bounded Supervisor state/logs through the shared backend."""
    for service in (
        "apache2", "isc-dhcp-server", "ztp-monitor",
        "switch-collection", "manual-ztp",
    ):
        try:
            active = runtime_backend.is_active(service)
            enabled = runtime_backend.is_enabled(service)
            builder.write_json(
                f"server/runtime/{safe_component(service)}.status.json",
                {
                    "backend": runtime_backend.name,
                    "service": service,
                    "active": active,
                    "enabled": enabled,
                },
                source=f"runtime:{service}:status",
            )
            log_text = runtime_backend.read_log(service)
            builder.write(
                f"server/runtime/{safe_component(service)}.log.txt",
                sanitize_text(log_text).encode("utf-8"),
                source=f"runtime:{service}:log", redacted=True,
            )
        except RuntimeContractError as exc:
            builder.warn(f"runtime evidence {service}: {exc}")


def collect_server_commands(
    builder: BundleBuilder, since_minutes: int, project: Path,
) -> None:
    since_epoch = int(time.time()) - since_minutes * 60
    runtime_backend = service_runtime_backend()
    commands = [
        ("date", ["date", "-Is"]),
        ("date_epoch", ["date", "+%s"]),
        ("uname", ["uname", "-a"]),
        ("uptime", ["uptime"]),
        ("timedatectl", ["timedatectl"]),
        ("os_release", ["cat", "/etc/os-release"]),
        ("ip_address", ["ip", "-details", "-json", "address", "show"]),
        ("ip_route_v4", ["ip", "-4", "route", "show", "table", "all"]),
        ("ip_route_v6", ["ip", "-6", "route", "show", "table", "all"]),
        ("ip_rule", ["ip", "rule", "show"]),
        ("ip_neigh", ["ip", "neigh", "show"]),
        ("listening_sockets", ["ss", "-lntup"]),
        ("filesystem", ["df", "-hT"]),
        ("worker_processes", [
            "pgrep", "-a", "-f",
            "12-ztp-monitor.py|manual-ztp-worker.py|switch-collection-worker.py",
        ]),
        ("apparmor", ["aa-status"]),
        ("python_version", ["python3", "--version"]),
        ("apache_version", ["apache2ctl", "-v"]),
        ("apache_vhosts", ["apache2ctl", "-S"]),
        ("apache_configtest", ["apache2ctl", "configtest"]),
        ("dhcp_configtest", ["dhcpd", "-t", "-cf", "/etc/dhcp/dhcpd.conf"]),
    ]
    inventory_command = [
        "python3", str(ROOT / "ztp/tools/dhcp_runtime_inventory.py"),
    ]
    if runtime_backend.name == "systemd":
        inventory_command.extend([
            "--journal", "--journal-since", f"@{since_epoch}",
        ])
    inventory_command.extend([
        "--leases", "/var/lib/dhcp/dhcpd.leases",
        "--inventory", str(project / "02-devices_config.csv"),
        "--include-known", "--stdout",
    ])
    commands.append(("dhcp_runtime_inventory", inventory_command))
    if runtime_backend.name == "systemd":
        commands.extend([
            ("apache_active", ["systemctl", "is-active", "apache2"]),
            ("apache_enabled", ["systemctl", "is-enabled", "apache2"]),
            ("dhcp_active", ["systemctl", "is-active", "isc-dhcp-server"]),
            ("dhcp_enabled", ["systemctl", "is-enabled", "isc-dhcp-server"]),
            ("apache_status", [
                "systemctl", "status", "apache2", "--no-pager", "-l",
            ]),
            ("dhcp_status", [
                "systemctl", "status", "isc-dhcp-server", "--no-pager", "-l",
            ]),
            ("dhcp_journal", [
                "journalctl", "-u", "isc-dhcp-server", "--since",
                f"@{since_epoch}", "--no-pager", "-o", "short-iso-precise",
                "-n", "10000",
            ]),
            ("apache_journal", [
                "journalctl", "-u", "apache2", "--since", f"@{since_epoch}",
                "--no-pager", "-o", "short-iso-precise", "-n", "5000",
            ]),
        ])
    for command_id, argv in commands:
        builder.capture_command(command_id, argv)
    if runtime_backend.name == "supervisor":
        collect_supervisor_runtime_evidence(builder, runtime_backend)


def _bound_staged_members(descriptor: int, prefix: tuple[str, ...] = ()):
    """Read staged regular files through directory descriptors only."""
    for name in sorted(os.listdir(descriptor)):
        if name in {"", ".", ".."} or "/" in name:
            raise DiagnosticError("unsafe staged member name")
        info = os.stat(name, dir_fd=descriptor, follow_symlinks=False)
        relative = prefix + (name,)
        safe_relative("/".join(relative))
        if stat.S_ISDIR(info.st_mode):
            child_fd = _open_directory_at(descriptor, name)
            try:
                opened = os.fstat(child_fd)
                if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
                    raise DiagnosticError("staged directory changed during archive")
                yield from _bound_staged_members(child_fd, relative)
            finally:
                os.close(child_fd)
            continue
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise DiagnosticError("unsafe staged member type")
        leaf_fd = os.open(
            name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
            dir_fd=descriptor,
        )
        with os.fdopen(leaf_fd, "rb") as stream:
            opened = os.fstat(stream.fileno())
            if (
                not stat.S_ISREG(opened.st_mode)
                or opened.st_nlink != 1
                or (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino)
            ):
                raise DiagnosticError("staged member changed during archive")
            data = stream.read(MAX_MEMBER_BYTES + 1)
            after = os.fstat(stream.fileno())
            if len(data) > MAX_MEMBER_BYTES or (
                after.st_dev, after.st_ino, after.st_size
            ) != (opened.st_dev, opened.st_ino, opened.st_size):
                raise DiagnosticError("staged member changed or exceeded limit")
        yield "/".join(relative), data, int(info.st_mtime)


def _create_archive_bound(
    staging: BoundOutputDirectory, output_root: BoundOutputDirectory,
    destination: Path, top_level: str,
) -> str:
    temporary_name = ".ztp-diagnostics." + os.urandom(16).hex() + ".tar.gz"
    if destination.parent != output_root.path or not SAFE_HOSTNAME.fullmatch(top_level):
        raise DiagnosticError("unsafe diagnostic archive destination")
    descriptor = os.open(
        temporary_name,
        os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
        0o600, dir_fd=output_root.fd,
    )
    linked_final = False
    published_info = None
    publication_complete = False
    try:
        # Keep the original inode open until publication is verified. Reopening
        # only the temporary *name* would trust an attacker-controlled rebind.
        with os.fdopen(os.dup(descriptor), "wb") as stream:
            with tarfile.open(fileobj=stream, mode="w:gz") as archive:
                root_info = tarfile.TarInfo(top_level)
                root_info.type = tarfile.DIRTYPE
                root_info.mode = 0o700
                root_info.uid = root_info.gid = 0
                root_info.uname = root_info.gname = "root"
                root_info.mtime = int(time.time())
                archive.addfile(root_info)
                for relative, data, mtime in _bound_staged_members(staging.fd):
                    info = tarfile.TarInfo(f"{top_level}/{relative}")
                    info.size = len(data)
                    info.mode = 0o600
                    info.uid = info.gid = 0
                    info.uname = info.gname = "root"
                    info.mtime = mtime
                    import io
                    archive.addfile(info, io.BytesIO(data))
            stream.flush()
            os.fsync(stream.fileno())
        written_info = os.fstat(descriptor)
        if not stat.S_ISREG(written_info.st_mode) or written_info.st_nlink != 1:
            raise DiagnosticError("unsafe original diagnostic archive")
        verify_fd = os.open(
            temporary_name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
            dir_fd=output_root.fd,
        )
        with os.fdopen(verify_fd, "rb") as stream:
            temporary_info = os.fstat(stream.fileno())
            if (
                not stat.S_ISREG(temporary_info.st_mode)
                or temporary_info.st_nlink != 1
                or (temporary_info.st_dev, temporary_info.st_ino) != (
                    written_info.st_dev, written_info.st_ino
                )
            ):
                raise DiagnosticError("temporary diagnostic archive was replaced")
            with tarfile.open(fileobj=stream, mode="r:gz") as archive:
                for member in archive.getmembers():
                    path = PurePosixPath(member.name)
                    if (
                        path.is_absolute()
                        or any(part in {"", ".", ".."} for part in path.parts)
                        or not (member.isdir() or member.isfile())
                    ):
                        raise DiagnosticError(f"unsafe final archive member: {member.name}")
            stream.seek(0)
            expected_digest = hashlib.sha256()
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                expected_digest.update(chunk)
            verified_info = os.fstat(stream.fileno())
            if (
                verified_info.st_size != written_info.st_size
                or verified_info.st_mtime_ns != written_info.st_mtime_ns
                or verified_info.st_ctime_ns != written_info.st_ctime_ns
            ):
                raise DiagnosticError("diagnostic archive changed during verification")
        named_info = os.stat(
            temporary_name, dir_fd=output_root.fd, follow_symlinks=False,
        )
        if (
            not stat.S_ISREG(named_info.st_mode)
            or (named_info.st_dev, named_info.st_ino) != (
                written_info.st_dev, written_info.st_ino
            )
        ):
            raise DiagnosticError("temporary diagnostic archive name was replaced")
        output_root.assert_name_bound()
        # linkat is atomic no-replace on macOS and Linux; a concurrent final
        # symlink or regular file causes EEXIST rather than an overwrite.
        os.link(
            temporary_name, destination.name,
            src_dir_fd=output_root.fd, dst_dir_fd=output_root.fd,
            follow_symlinks=False,
        )
        linked_final = True
        published_info = os.stat(
            destination.name, dir_fd=output_root.fd, follow_symlinks=False,
        )
        if (
            not stat.S_ISREG(published_info.st_mode)
            or (published_info.st_dev, published_info.st_ino) != (
                written_info.st_dev, written_info.st_ino
            )
        ):
            raise DiagnosticError("diagnostic archive source changed during publication")
        os.unlink(temporary_name, dir_fd=output_root.fd)
        final_fd = os.open(
            destination.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
            dir_fd=output_root.fd,
        )
        with os.fdopen(final_fd, "rb") as stream:
            final_info = os.fstat(stream.fileno())
            if (
                not stat.S_ISREG(final_info.st_mode)
                or (final_info.st_dev, final_info.st_ino) != (
                    written_info.st_dev, written_info.st_ino
                )
            ):
                raise DiagnosticError("diagnostic archive changed after publication")
            digest = hashlib.sha256()
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
            final_after = os.fstat(stream.fileno())
            if (
                final_after.st_size != final_info.st_size
                or final_after.st_mtime_ns != final_info.st_mtime_ns
            ):
                raise DiagnosticError("diagnostic archive changed during final read")
        if digest.digest() != expected_digest.digest():
            raise DiagnosticError("diagnostic archive bytes changed after publication")
        final_name_info = os.stat(
            destination.name, dir_fd=output_root.fd, follow_symlinks=False,
        )
        if (
            not stat.S_ISREG(final_name_info.st_mode)
            or (final_name_info.st_dev, final_name_info.st_ino) != (
                written_info.st_dev, written_info.st_ino
            )
        ):
            raise DiagnosticError("diagnostic archive name changed after publication")
        output_root.assert_name_bound()
        publication_complete = True
        return digest.hexdigest()
    finally:
        try:
            if linked_final and not publication_complete and published_info is not None:
                # Only clean the identity this call observed immediately after
                # linking. A later replacement with a different inode is left
                # untouched. Standard unlink cannot atomically compare identity
                # against a concurrent same-UID name swap.
                try:
                    current_info = os.stat(
                        destination.name, dir_fd=output_root.fd,
                        follow_symlinks=False,
                    )
                    if (
                        current_info.st_dev, current_info.st_ino,
                        stat.S_IFMT(current_info.st_mode),
                    ) == (
                        published_info.st_dev, published_info.st_ino,
                        stat.S_IFMT(published_info.st_mode),
                    ):
                        os.unlink(destination.name, dir_fd=output_root.fd)
                except FileNotFoundError:
                    pass
        finally:
            try:
                os.unlink(temporary_name, dir_fd=output_root.fd)
            except FileNotFoundError:
                pass
            finally:
                os.close(descriptor)


def create_archive(
    staging: Path | BoundOutputDirectory, destination: Path, top_level: str,
    *, output_root: Optional[BoundOutputDirectory] = None,
) -> Optional[str]:
    if isinstance(staging, BoundOutputDirectory):
        if output_root is None:
            raise DiagnosticError("bound archive requires a bound output root")
        return _create_archive_bound(staging, output_root, destination, top_level)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=".ztp-diagnostics.", suffix=".tar.gz", dir=str(destination.parent)
    )
    os.close(descriptor)
    temporary = Path(temporary_name)
    try:
        with tarfile.open(temporary, "w:gz") as archive:
            root_info = tarfile.TarInfo(top_level)
            root_info.type = tarfile.DIRTYPE
            root_info.mode = 0o700
            root_info.uid = root_info.gid = 0
            root_info.uname = root_info.gname = "root"
            root_info.mtime = int(time.time())
            archive.addfile(root_info)
            for source in sorted(staging.rglob("*")):
                if source.is_dir():
                    continue
                if source.is_symlink() or not source.is_file():
                    raise DiagnosticError(f"unsafe staged member: {source}")
                relative = source.relative_to(staging).as_posix()
                safe_relative(relative)
                data = source.read_bytes()
                info = tarfile.TarInfo(f"{top_level}/{relative}")
                info.size = len(data)
                info.mode = 0o600
                info.uid = info.gid = 0
                info.uname = info.gname = "root"
                info.mtime = int(source.stat().st_mtime)
                import io
                archive.addfile(info, io.BytesIO(data))
        os.chmod(temporary, 0o600)
        with tarfile.open(temporary, "r:gz") as archive:
            for member in archive.getmembers():
                path = PurePosixPath(member.name)
                if (
                    path.is_absolute()
                    or any(part in {"", ".", ".."} for part in path.parts)
                    or not (member.isdir() or member.isfile())
                ):
                    raise DiagnosticError(f"unsafe final archive member: {member.name}")
        if destination.exists() or destination.is_symlink():
            raise DiagnosticError(f"refusing to overwrite output: {destination}")
        os.replace(temporary, destination)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def parse_args(argv: Optional[list[str]] = None) -> argparse.Namespace:
    parser = cli_args.create_parser(
        description="收集 ZTP/DHCP/Apache/monitor 安全脱敏排错包（只读）",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "示例:\n"
            "  sudo python3 tools/collect-ztp-diagnostics.py -p 2099-example-site --scope air\n"
            "  sudo python3 tools/collect-ztp-diagnostics.py -p 2099-example-site "
            "--scope prod --devices 'leaf[01-04]'\n"
            "未指定 --host / --devices 时只收管理服务器证据；指定目标设备才尝试只读 BatchMode SSH。"
        ),
    )
    cli_args.reject_retired_flag(parser, "--type", replacement="--scope")
    cli_args.reject_retired_flag(parser, "--since", replacement="--since-minutes")

    cli_args.add_project_arg(parser, required=False)
    scope_group = parser.add_mutually_exclusive_group()
    scope_group.add_argument(
        "--air", action="store_true",
        help="仅收集 AIR 仿真环境证据（等价于 --scope air）。取值格式：布尔开关。默认范围 all。约束：与 --prod/--scope 互斥。",
    )
    scope_group.add_argument(
        "--prod", action="store_true",
        help="仅收集 Production 生产环境证据（等价于 --scope prod）。取值格式：布尔开关。默认范围 all。约束：与 --air/--scope 互斥。",
    )
    scope_group.add_argument(
        "--scope", choices=("air", "prod"), dest="scope_type",
        help=cli_args.format_param_help(cli_args.CLI_PARAMETER_SPECS["scope"], choices=("air", "prod")),
    )
    parser.add_argument(
        "--host", action="append", default=[],
        help=f"指定精确目标交换机 hostname（可重复传入，上限 {MAX_HOSTS} 台）。取值格式：安全主机名字符串。默认不采远端设备。约束：与 --devices 互斥，需明确 --scope prod/air。",
    )
    cli_args.add_devices_arg(
        parser, dest="devices",
        help_extra=f"上限 {MAX_HOSTS} 台；与 --host 互斥，且必须明确指定 --scope prod 或 --scope air（或 --prod / --air）。",
    )
    parser.add_argument(
        "--server-only", action="store_true",
        help="即使指定 --host 或 --devices 也仅抽取本地服务端已有证据，不发起 SSH。取值格式：布尔开关。默认关闭。约束：纯本地只读。",
    )
    cli_args.add_since_minutes_arg(
        parser, default=1440, min_value=1, max_value=10080, dest="since_minutes",
    )
    cli_args.add_output_dir_arg(
        parser, dest="output_dir",
        help_extra="默认 /var/tmp/ztp-diagnostics（必须位于 Apache DocumentRoot 之外且权限 0700）。",
    )
    parser.add_argument(
        "--identity",
        help=("可选 SSH 私钥文件路径。取值格式：私钥路径。默认取操作员 ~/.ssh/id_ed25519（root 时不指定）。"
              "约束：仅只读建连，绝不打包私钥内容。"),
    )
    parser.add_argument(
        "--known-hosts",
        help=("只读 SSH known_hosts 文件路径。取值格式：文件路径。默认取操作员 ~/.ssh/known_hosts（回退 /root/.ssh/known_hosts）。"
              "约束：严格校验主机指纹，不接受或删除条目。"),
    )
    cli_args.add_json_arg(parser)
    args = parser.parse_args(argv)
    if args.host and args.devices:
        parser.error("--host 与 --devices 互斥，禁止同时指定")
    if args.devices:
        try:
            sel = hostname_ranges.parse_selector(args.devices, option="--devices", allow_all=False)
            literal_est = [pat[0] for pat in sel.patterns if "[" not in pat[0] and "*" not in pat[0]]
            if len(literal_est) > MAX_HOSTS:
                parser.error(f"--devices 最多 {MAX_HOSTS} 台")
        except hostname_ranges.SelectorError as exc:
            parser.error(str(exc))
    if len(args.host) > MAX_HOSTS:
        parser.error(f"--host 最多 {MAX_HOSTS} 台")
    if len(args.host) != len(set(args.host)):
        parser.error("--host 不得重复")
    args.scope = "air" if args.air else "prod" if args.prod else args.scope_type or "all"
    if (args.host or args.devices) and args.scope == "all":
        parser.error("指定 --host 或 --devices 时必须明确 --scope prod/air（或 --prod / --air）")
    if not args.project:
        try:
            from tools import project_loader
            resolved_proj = project_loader.resolve_project_dir(caller_file=__file__, http_root=ROOT)
            args.project = str(resolved_proj)
        except Exception as exc:
            parser.error(f"未传 -p/--project 且无法解析当前激活项目：{exc}")
    # I-006 (owner 2026-10-27 scheme item 1): read the operator's ~/.ssh -- the switches trust the operator's key in
    # way A.  The operator owns the active project.
    known_hosts, identity = "/root/.ssh/known_hosts", None
    if os.environ.get(RUNTIME_BACKEND_ENV) != "supervisor":
        try:
            resolution = operator_identity.resolve_operator(operator_identity.active_project(ROOT))
        except ImportError as exc:
            print(f"[WARN] 无法判定操作员（模块缺失：{exc}）；--known-hosts、--identity 用原默认值", file=sys.stderr)
        except ValueError as exc:  # project_contract.ActiveProjectPointerError
            print(f"[WARN] 无法判定操作员（{exc}）；--known-hosts、--identity 用原默认值", file=sys.stderr)
        else:
            if resolution.refusal is not None:
                print(f"[WARN] {resolution.refusal}；--known-hosts、--identity 用原默认值", file=sys.stderr)
            else:
                print(
                    f"[INFO] {resolution.banner}",
                    file=sys.stderr if getattr(args, "json", False) else sys.stdout,
                )
                if resolution.operator is not None:
                    ssh = Path(resolution.operator.home) / ".ssh"
                    known_hosts = str(ssh / "known_hosts")
                    identity = None if resolution.operator.uid == 0 else str(ssh / "id_ed25519")
    if args.known_hosts is None:
        args.known_hosts = known_hosts
    if args.identity is None:
        args.identity = identity
    return args


def _main(argv: Optional[list[str]] = None) -> int:
    try:
        args = parse_args(argv)
        project = resolve_project(args.project)
        with prepare_output_root(args.output_dir) as output_root:
            stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            artifact_id = f"{stamp}-{project.name}-{args.scope}"
            destination = output_root.path / f"ztp-diagnostics-{artifact_id}.tar.gz"
            try:
                os.stat(destination.name, dir_fd=output_root.fd, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                raise DiagnosticError(f"output already exists: {destination}")
            output_root.assert_name_bound()
            with _private_bound_child(output_root) as temporary:
                with _private_bound_child(temporary, artifact_id) as staging:
                    builder = BundleBuilder(staging, artifact_id)
                    try:
                        active_project = runtime_active_project()
                    except ImportError as exc:
                        active_project = None
                        builder.warn(f"active project not resolved, missing module: {exc}")
                    except ValueError as exc:  # project_contract.ActiveProjectPointerError
                        active_project = None
                        builder.warn(str(exc))
                    snapshot, report = load_latest_report(project)
                    selected = (
                        select_devices(
                            report,
                            args.host,
                            args.scope,
                            project=project,
                            devices_expr=getattr(args, "devices", None),
                        )
                        if (args.host or getattr(args, "devices", None))
                        else []
                    )
                    selected_names = [str(item.get("hostname") or "") for item in selected]
                    collect_project_inputs(builder, project)
                    collect_runtime_files(builder, project)
                    collect_selected_published_configs(builder, selected, project)
                    collect_selected_operation_metadata(builder, project, selected_names)
                    collect_server_commands(builder, args.since_minutes, project)
                    collect_public_key_fingerprints(builder)
                    collect_monitor_state(builder, project, snapshot, selected)
                    collect_switch_archives(
                        builder, project, selected_names,
                    )
                    if selected and not args.server_only:
                        if active_project != project:
                            active_text = str(active_project) if active_project else "unresolved"
                            builder.warn(
                                "live SSH collection is allowed only for the active runtime "
                                f"project; requested={project}, active={active_text}. "
                                "Device SSH was skipped; server/project evidence is retained."
                            )
                        else:
                            try:
                                identity, known_hosts = validate_ssh_inputs(
                                    args.identity, args.known_hosts
                                )
                            except (DiagnosticError, OSError) as exc:
                                builder.warn(
                                    f"live SSH inputs are unavailable; device collection skipped: {exc}"
                                )
                            else:
                                for device in selected:
                                    collect_live_device(
                                        builder, device,
                                        identity=identity, known_hosts=known_hosts,
                                    )
                    builder.finalize({
                        "generated_at": dt.datetime.now().astimezone().isoformat(timespec="seconds"),
                        "collector_host": socket.gethostname(),
                        "project": project.name, "project_path": str(project),
                        "runtime_active_project": (
                            active_project.name if active_project is not None else None
                        ),
                        "runtime_active_project_path": (
                            str(active_project) if active_project is not None else None
                        ),
                        "scope": args.scope, "selected_hosts": selected_names,
                        "server_only": bool(args.server_only or not selected_names),
                        "since_minutes": args.since_minutes,
                    })
                    digest = create_archive(
                        staging, destination, artifact_id, output_root=output_root,
                    )
            output_root.assert_name_bound()
            if getattr(args, "json", False):
                print(json.dumps({
                    "archive": str(destination),
                    "sha256": digest,
                    "project": project.name,
                    "scope": args.scope,
                    "selected_hosts": selected_names,
                    "warnings": list(builder.warnings),
                }, ensure_ascii=False))
            else:
                print(f"[OK] 诊断包：{destination}")
                print(f"[OK] SHA256：{digest}")
                print(f"[INFO] 安全复制示例：scp root@<ztp-server>:{destination} .")
            return 2 if builder.warnings else 0
    except (DiagnosticError, OSError, ValueError, tarfile.TarError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1


def main(argv: Optional[list[str]] = None) -> int:
    previous_umask = os.umask(0o077)
    try:
        return _main(argv)
    finally:
        os.umask(previous_umask)


if __name__ == "__main__":
    raise SystemExit(main())
