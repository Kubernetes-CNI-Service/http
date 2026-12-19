#!/usr/bin/env python3
"""Persistent bringup state store, UFM HA gate, and non-blocking instance lock.

Maintains ``<project>/99-output-bringup/device-state.json`` (single writer in the
main bringup process via same-directory temporary file + ``fsync`` + ``os.replace``)
and coordinates non-blocking instance detection through ``fcntl.flock`` on
``<project>/99-output-bringup/.bringup.lock`` (v3.1.19 BU1.1 / Y21-1).
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
import copy
from datetime import datetime, timezone
import errno
import fcntl
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import threading
import time
from types import MappingProxyType
from typing import Callable

LEGACY_STATE_SCHEMA_VERSION = 1
STATE_SCHEMA_VERSION = 2
SUPPORTED_STATE_SCHEMA_VERSIONS = (LEGACY_STATE_SCHEMA_VERSION, STATE_SCHEMA_VERSION)
BRINGUP_OUTPUT_DIRNAME = "99-output-bringup"
DEVICE_STATE_FILENAME = "device-state.json"
BRINGUP_LOCK_FILENAME = ".bringup.lock"
MAX_STATE_FILE_BYTES = 16 * 1024 * 1024
MAX_REASON_CHARS = 1024
MAX_TARGET_VERSION_CHARS = 256

IDENTITY_MODES = ("mac", "sn", "mac+sn", "ip_only")
BOUND_UFM_ROLES = ("primary", "secondary", None)

try:
    if __package__:
        from . import device_identity as _device_identity
    else:
        import device_identity as _device_identity
except ImportError:  # pragma: no cover
    _device_identity = None  # type: ignore[assignment]

FAMILY_IB = "ib"
FAMILY_UFM = "ufm"
SUPPORTED_FAMILIES = (FAMILY_IB, FAMILY_UFM)

IB_STAGES = ("initial_setup", "os", "bios", "cpld", "collect")
UFM_STAGES = ("config", "upgrade", "ha", "collect")
FAMILY_STAGES: Mapping[str, tuple[str, ...]] = MappingProxyType(
    {
        FAMILY_IB: IB_STAGES,
        FAMILY_UFM: UFM_STAGES,
    }
)

STATE_NOT_READY = "not-ready"
STATE_READY = "ready"
STATE_IN_PROGRESS = "in-progress"
STATE_FINISHED = "finished"
STATE_MANUAL = "manual"
STAGE_STATES = (
    STATE_NOT_READY,
    STATE_READY,
    STATE_IN_PROGRESS,
    STATE_FINISHED,
    STATE_MANUAL,
)
TERMINAL_STATES = frozenset({STATE_FINISHED, STATE_MANUAL})

UFM_ROLES = ("primary", "secondary", "standalone")
SINGLE_NODE_HA_REASON = "single-node UFM: HA not required"
RETRY_BACKOFF_MINUTES = (15, 35, 60, 90, 180)
MAX_STAGE_ATTEMPTS = 5

_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$")
_PRIMARY_UFM_LABEL_RE = re.compile(r"(?:^|[-_])(?:ufm-?0?1|primary|master)$", re.IGNORECASE)
_UNSET = object()


class DeviceStateError(ValueError):
    """Raised when device-state.json or a state mutation violates contract."""


class BringupLockBusyError(BlockingIOError):
    """Raised when <project>/99-output-bringup/.bringup.lock is already held."""


class BringupLock:
    """Held non-blocking exclusive flock handle on .bringup.lock."""

    def __init__(self, path: Path, fd: int) -> None:
        self.path = path
        self._fd: int | None = fd

    @property
    def fd(self) -> int | None:
        return self._fd

    def fileno(self) -> int:
        if self._fd is None:
            raise ValueError("bringup lock is already closed")
        return self._fd

    def release(self) -> None:
        fd = self._fd
        if fd is None:
            return
        self._fd = None
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)

    close = release

    def __enter__(self) -> BringupLock:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.release()


def bringup_output_dir(project_dir: str | os.PathLike[str]) -> Path:
    """Return <project>/99-output-bringup path."""
    return Path(project_dir) / BRINGUP_OUTPUT_DIRNAME


def device_state_path(project_dir: str | os.PathLike[str]) -> Path:
    """Return <project>/99-output-bringup/device-state.json path."""
    return bringup_output_dir(project_dir) / DEVICE_STATE_FILENAME


def bringup_lock_path(project_dir: str | os.PathLike[str]) -> Path:
    """Return <project>/99-output-bringup/.bringup.lock path."""
    return bringup_output_dir(project_dir) / BRINGUP_LOCK_FILENAME


def _resolve_validated_bringup_dir(
    project_dir: str | os.PathLike[str],
    *,
    create: bool,
) -> Path | None:
    """Resolve and validate <project>/99-output-bringup within its owning project root."""
    raw_project = Path(project_dir)
    if not os.path.lexists(raw_project):
        if not create:
            return None
        raw_project.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        resolved_project = raw_project.resolve(strict=True)
    except OSError as exc:
        raise DeviceStateError(f"cannot resolve project directory {raw_project}: {exc}") from exc
    if not resolved_project.is_dir():
        raise DeviceStateError(f"project path is not a directory: {raw_project}")

    candidate = resolved_project / BRINGUP_OUTPUT_DIRNAME

    # Support repo-level entry symlink: <http_root>/infiniband/bringup/99-output-bringup
    # -> ../../DAY0-Prepare/activate-project/99-output-bringup
    if (
        resolved_project.name == "bringup"
        and resolved_project.parent.name == "infiniband"
        and os.path.islink(candidate)
    ):
        http_root = resolved_project.parents[1]
        day0_dir = http_root / "DAY0-Prepare"
        pointer = day0_dir / "activate-project"
        try:
            resolved_day0 = day0_dir.resolve(strict=True)
            active_project = pointer.resolve(strict=True)
        except OSError as exc:
            raise DeviceStateError(
                f"dangling or invalid bringup entry symlink: {candidate}"
            ) from exc
        if active_project.parent != resolved_day0 or not active_project.is_dir():
            raise DeviceStateError(
                f"bringup entry symlink escapes DAY0-Prepare active project: {candidate}"
            )
        expected_target = active_project / BRINGUP_OUTPUT_DIRNAME
        if os.path.islink(expected_target):
            raise DeviceStateError(
                f"project bringup output directory must not be a symlink: {expected_target}"
            )
        if not os.path.lexists(expected_target):
            if not create:
                return None
            expected_target.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            resolved_out = candidate.resolve(strict=True)
            expected_resolved = expected_target.resolve(strict=True)
        except OSError as exc:
            raise DeviceStateError(
                f"cannot resolve bringup entry symlink {candidate}: {exc}"
            ) from exc
        if resolved_out != expected_resolved or not resolved_out.is_dir():
            raise DeviceStateError(
                f"bringup entry symlink {candidate} does not point to {expected_resolved}"
            )
        return resolved_out

    if os.path.islink(candidate):
        raise DeviceStateError(
            f"project bringup output directory must not be a symlink: {candidate}"
        )
    if not os.path.lexists(candidate):
        if not create:
            return None
        candidate.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        st_dir = candidate.lstat()
        resolved_out = candidate.resolve(strict=True)
    except OSError as exc:
        raise DeviceStateError(f"cannot inspect bringup output directory {candidate}: {exc}") from exc
    if stat.S_ISLNK(st_dir.st_mode) or not stat.S_ISDIR(st_dir.st_mode):
        raise DeviceStateError(f"bringup output path is not a regular directory: {candidate}")
    if resolved_out.parent != resolved_project or resolved_out != resolved_project / BRINGUP_OUTPUT_DIRNAME:
        raise DeviceStateError(
            f"bringup output directory {resolved_out} escapes project root {resolved_project}"
        )
    return resolved_out


def _ensure_bringup_dir(project_dir: str | os.PathLike[str]) -> Path:
    resolved = _resolve_validated_bringup_dir(project_dir, create=True)
    assert resolved is not None
    return resolved


def acquire_bringup_lock(project_dir: str | os.PathLike[str]) -> BringupLock:
    """Acquire non-blocking exclusive flock on <project>/99-output-bringup/.bringup.lock."""
    resolved_dir = _ensure_bringup_dir(project_dir)
    lock_file = resolved_dir / BRINGUP_LOCK_FILENAME
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(lock_file, flags, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            # Retry once after 2ms in case a read-only LOCK_SH probe overlapped.
            time.sleep(0.002)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as exc:
        os.close(fd)
        if exc.errno in {errno.EACCES, errno.EAGAIN, errno.EWOULDBLOCK}:
            raise BringupLockBusyError(
                errno.EAGAIN, f"another bringup instance holds {lock_file}"
            ) from exc
        raise
    return BringupLock(lock_file, fd)


def _probe_bringup_lock(project_dir: str | os.PathLike[str]) -> tuple[bool, str | None]:
    """Return ``(locked_or_indeterminate, indeterminate_reason)`` for ``.bringup.lock``."""
    try:
        resolved_dir = _resolve_validated_bringup_dir(project_dir, create=False)
    except (DeviceStateError, OSError) as exc:
        return True, str(exc)
    if resolved_dir is None:
        return False, None

    lock_file = resolved_dir / BRINGUP_LOCK_FILENAME
    flags = (
        os.O_RDONLY
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        fd = os.open(lock_file, flags)
    except FileNotFoundError:
        return False, None
    except OSError as exc:
        return True, f"cannot open {lock_file}: {exc}"

    try:
        st_lock = os.fstat(fd)
        if not stat.S_ISREG(st_lock.st_mode):
            return True, f"non-regular bringup lock {lock_file}"
        try:
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError:
            return True, None
        except OSError as exc:
            if exc.errno in {errno.EACCES, errno.EAGAIN, errno.EWOULDBLOCK}:
                return True, None
            return True, f"flock probe failed on {lock_file}: {exc}"
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        return False, None
    finally:
        os.close(fd)


def is_bringup_running(project_dir: str | os.PathLike[str]) -> bool:
    """Read-only non-blocking flock probe for an active bringup holder (Y21-1).

    Only ``FileNotFoundError`` or a clean non-blocking ``LOCK_SH`` acquisition proves
    that no bringup instance holds the lock; ``PermissionError`` or unexpected probe
    failures conservatively report ``True`` so callers never assume unlocked.
    """
    running, _indeterminate = _probe_bringup_lock(project_dir)
    return running


def _parse_timestamp_epoch(value: str | int | float | datetime) -> float:
    if isinstance(value, bool):
        raise DeviceStateError("timestamp must not be boolean")
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, datetime):
        dt = value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    if isinstance(value, str):
        raw = value.strip()
        if not raw:
            raise DeviceStateError("timestamp string must not be empty")
        normalized = raw[:-1] + "+00:00" if raw.endswith(("Z", "z")) else raw
        try:
            dt = datetime.fromisoformat(normalized)
        except ValueError as exc:
            raise DeviceStateError(f"invalid ISO-8601 timestamp: {value!r}") from exc
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    raise DeviceStateError(f"unsupported timestamp type: {type(value).__name__}")


def utc_now_iso(now: str | int | float | datetime | None = None) -> str:
    """Return canonical UTC ISO-8601 timestamp text."""
    if now is None:
        dt = datetime.now(timezone.utc).replace(microsecond=0)
        return dt.isoformat().replace("+00:00", "Z")
    if isinstance(now, str):
        epoch = _parse_timestamp_epoch(now)
        dt = datetime.fromtimestamp(epoch, tz=timezone.utc)
        if dt.microsecond:
            return dt.isoformat().replace("+00:00", "Z")
        return dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")
    epoch = _parse_timestamp_epoch(now)
    dt = datetime.fromtimestamp(epoch, tz=timezone.utc)
    if dt.microsecond:
        return dt.isoformat().replace("+00:00", "Z")
    return dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _validate_hostname(value: object, label: str = "hostname") -> str:
    if type(value) is not str:
        raise DeviceStateError(f"{label} must be string")
    text = value.strip()
    if not text or text != value or _HOSTNAME_RE.fullmatch(text) is None or text.casefold() == "na":
        raise DeviceStateError(f"invalid {label}: {value!r}")
    return text


def _normalize_family(value: object) -> str:
    if type(value) is not str:
        raise DeviceStateError("device family must be string")
    folded = value.strip().casefold()
    if folded == "ibsw":
        return FAMILY_IB
    if folded in SUPPORTED_FAMILIES:
        return folded
    raise DeviceStateError(f"unsupported device family: {value!r}")


def _validate_reason(value: object) -> str:
    if value is None:
        return ""
    if type(value) is not str:
        raise DeviceStateError("stage reason must be string")
    if "\x00" in value or len(value) > MAX_REASON_CHARS:
        raise DeviceStateError("stage reason exceeds bounds or contains NUL")
    return value


def _validate_config_mode(value: object) -> str:
    if type(value) is not str or value not in {"patch", "replace"}:
        raise DeviceStateError(f"config_mode must be 'patch' or 'replace', got {value!r}")
    return value


def _normalize_mac_value(value: object) -> str:
    if value is None:
        return ""
    if type(value) is not str:
        raise DeviceStateError("eth0_mac must be string")
    if _device_identity is not None:
        try:
            return _device_identity.normalize_mac(value)
        except ValueError as exc:
            raise DeviceStateError(f"invalid eth0_mac {value!r}: {exc}") from exc
    cleaned = value.strip()
    if cleaned.casefold() in {"", "na", "n/a", "none", "null", "tbd", "-"}:
        return ""
    hex_only = re.sub(r"[.:-]", "", cleaned)
    if len(hex_only) != 12 or not re.fullmatch(r"[0-9A-Fa-f]{12}", hex_only):
        raise DeviceStateError(f"invalid eth0_mac: {value!r}")
    low = hex_only.lower()
    return ":".join(low[i : i + 2] for i in range(0, 12, 2))


def _normalize_sn_value(value: object) -> str:
    if value is None:
        return ""
    if type(value) is not str:
        raise DeviceStateError("sn must be string")
    if _device_identity is not None:
        try:
            return _device_identity.normalize_sn(value, allow_empty=True)
        except ValueError as exc:
            raise DeviceStateError(f"invalid sn {value!r}: {exc}") from exc
    cleaned = value.strip()
    if cleaned.casefold() in {"", "na", "n/a", "-"}:
        return ""
    upper = cleaned.upper()
    if not re.fullmatch(r"[A-Z0-9_-]{4,32}", upper):
        raise DeviceStateError(f"invalid sn: {value!r}")
    return upper


def derive_identity_mode(eth0_mac: str, sn: str) -> str:
    """Derive canonical v2 `identity_mode` (`mac` | `sn` | `mac+sn` | `ip_only`) from normalized keys."""
    if eth0_mac and sn:
        return "mac+sn"
    if eth0_mac:
        return "mac"
    if sn:
        return "sn"
    return "ip_only"


def make_bound_identity(
    *,
    eth0_mac: object = "",
    sn: object = "",
    ufm_role: object = None,
    family: str = FAMILY_IB,
    identity_mode: object = None,
) -> dict[str, object]:
    """Construct and validate a device-level `bound_identity` record (`schema_version: 2`)."""
    norm_family = _normalize_family(family)
    norm_mac = _normalize_mac_value(eth0_mac)
    norm_sn = _normalize_sn_value(sn)
    eff_role = None if ufm_role == "standalone" else ufm_role
    if norm_family == FAMILY_IB:
        if eff_role is not None:
            raise DeviceStateError("IB device bound_identity.ufm_role must be null")
    else:
        if eff_role not in BOUND_UFM_ROLES:
            raise DeviceStateError(f"invalid bound_identity.ufm_role: {ufm_role!r}")

    derived_mode = derive_identity_mode(norm_mac, norm_sn)
    if identity_mode is None:
        eff_mode = derived_mode
    else:
        if type(identity_mode) is not str:
            raise DeviceStateError("bound_identity.identity_mode must be string")
        mapped_mode = "ip_only" if identity_mode.strip().casefold() == "pending" else identity_mode.strip()
        if mapped_mode not in IDENTITY_MODES:
            raise DeviceStateError(f"unsupported bound_identity.identity_mode: {identity_mode!r}")
        eff_mode = mapped_mode

    return {
        "identity_mode": eff_mode,
        "eth0_mac": norm_mac,
        "sn": norm_sn,
        "ufm_role": eff_role,
    }


def _normalize_bound_identity(
    raw_bound: object,
    *,
    family: str,
    ufm_role_hint: object = None,
) -> dict[str, object]:
    if not isinstance(raw_bound, Mapping):
        raise DeviceStateError("bound_identity must be mapping")
    allowed_keys = {"identity_mode", "eth0_mac", "sn", "ufm_role"}
    if set(raw_bound.keys()) - allowed_keys:
        raise DeviceStateError("bound_identity contains unsupported fields")
    hint_role = ufm_role_hint if ufm_role_hint in {"primary", "secondary"} else None
    raw_ufm_role = raw_bound.get("ufm_role", hint_role if family == FAMILY_UFM else None)
    if family == FAMILY_UFM:
        if ufm_role_hint in {"primary", "secondary"} and raw_ufm_role not in {None, ufm_role_hint}:
            raise DeviceStateError(
                f"bound_identity.ufm_role {raw_ufm_role!r} disagrees with UFM role {ufm_role_hint!r}"
            )
        if ufm_role_hint == "standalone" and raw_ufm_role is not None:
            raise DeviceStateError("single-node UFM bound_identity.ufm_role must be null")
        eff_ufm_role = hint_role if raw_ufm_role is None else raw_ufm_role
    else:
        eff_ufm_role = raw_ufm_role
    return make_bound_identity(
        eth0_mac=raw_bound.get("eth0_mac", ""),
        sn=raw_bound.get("sn", ""),
        ufm_role=eff_ufm_role,
        family=family,
        identity_mode=raw_bound.get("identity_mode"),
    )


def _is_bound_identity_self_complete(bound: Mapping[str, object]) -> bool:
    """Check `identity_mode`-aware completeness without requiring `eth0_mac` on pure-SN devices."""
    mode = str(bound.get("identity_mode") or "ip_only")
    mac = str(bound.get("eth0_mac") or "")
    sn = str(bound.get("sn") or "")
    if mode == "sn":
        return bool(sn)
    if mode == "mac":
        return bool(mac)
    if mode == "mac+sn":
        return bool(mac and sn)
    if mode == "ip_only":
        return True
    return False


def _validate_target_version(value: object) -> str | None:
    if value is None:
        return None
    if type(value) is not str:
        raise DeviceStateError("completed_target_version must be string or null")
    if "\x00" in value or len(value) > MAX_TARGET_VERSION_CHARS:
        raise DeviceStateError("completed_target_version exceeds bounds or contains NUL")
    cleaned = value.strip()
    return cleaned if cleaned else None


def _validate_component_evidence(value: object) -> dict[str, object] | None:
    if value is None:
        return None
    if not isinstance(value, Mapping):
        raise DeviceStateError("verified_component_evidence must be mapping or null")
    return copy.deepcopy(dict(value))


def _stage_versions_match(family: str, stage: str, completed_ver: str, desired_ver: str) -> bool:
    left = completed_ver.strip()
    right = desired_ver.strip()
    if family == FAMILY_IB and stage == "os":
        return left.replace("-", ".").casefold() == right.replace("-", ".").casefold()
    return left.casefold() == right.casefold()


def _make_stage_entry(
    state: str,
    *,
    updated_at: str,
    reason: str = "",
    attempts: int = 0,
    next_at: str | None = None,
    mode: str | None = None,
    peer_blocked: bool = False,
    last: Mapping[str, object] | None = None,
    completed_target_version: str | None = None,
    verified_component_evidence: Mapping[str, object] | None = None,
    recheck_required: bool = False,
    include_v2_fields: bool = True,
) -> dict[str, object]:
    entry: dict[str, object] = {
        "state": state,
        "updated_at": updated_at,
        "reason": reason,
        "attempts": attempts,
        "next_at": next_at,
    }
    if mode is not None:
        entry["mode"] = mode
    if peer_blocked:
        entry["peer_blocked"] = True
    if last is not None:
        entry["last"] = dict(last)
    if include_v2_fields:
        entry["completed_target_version"] = completed_target_version
        entry["verified_component_evidence"] = (
            copy.deepcopy(dict(verified_component_evidence))
            if verified_component_evidence is not None
            else None
        )
        entry["recheck_required"] = bool(recheck_required)
    return entry


def _resolve_ufm_cluster(
    raw_ufm_devices: Iterable[str | tuple[str, str] | Mapping[str, object]],
    ufm_roles: Mapping[str, str] | None,
) -> tuple[list[tuple[str, str, bool, str]], dict[str, object]]:
    """Normalize UFM nodes into [(hostname, role, reachable, reason), ...] and cluster metadata."""
    parsed: list[tuple[str, str | None, bool, str]] = []
    seen_folded: set[str] = set()
    for item in raw_ufm_devices:
        role_hint: str | None = None
        reachable = True
        init_reason = ""
        if isinstance(item, str):
            host = _validate_hostname(item, "UFM hostname")
        elif isinstance(item, tuple) and len(item) == 2:
            host = _validate_hostname(item[0], "UFM hostname")
            role_hint = str(item[1])
        elif isinstance(item, Mapping):
            host = _validate_hostname(item.get("hostname"), "UFM hostname")
            if item.get("role") is not None:
                role_hint = str(item["role"])
            if "reachable" in item:
                if type(item["reachable"]) is not bool:
                    raise DeviceStateError("UFM reachable flag must be boolean")
                reachable = item["reachable"]
            init_reason = _validate_reason(item.get("reason"))
        else:
            raise DeviceStateError("invalid UFM device specification")
        folded = host.casefold()
        if folded in seen_folded:
            raise DeviceStateError(f"duplicate UFM hostname: {host}")
        seen_folded.add(folded)
        parsed.append((host, role_hint, reachable, init_reason))

    if len(parsed) > 2:
        raise DeviceStateError("UFM supports at most 2 nodes (primary and secondary)")
    if not parsed:
        return [], {"mode": "none", "primary": None, "secondary": None}

    if len(parsed) == 1:
        host, role_hint, reachable, init_reason = parsed[0]
        if role_hint not in {None, "standalone", "primary"}:
            raise DeviceStateError(f"single-node UFM cannot have role {role_hint!r}")
        role = role_hint or "standalone"
        return (
            [(host, role, reachable, init_reason)],
            {"mode": "single", "primary": host, "secondary": None},
        )

    # Two-node UFM HA pair: resolve primary and secondary.
    hosts = [item[0] for item in parsed]
    explicit_by_host: dict[str, str] = {}
    for host, role_hint, _reachable, _reason in parsed:
        if role_hint is not None:
            if role_hint not in {"primary", "secondary"}:
                raise DeviceStateError(f"paired UFM role must be primary or secondary, got {role_hint!r}")
            explicit_by_host[host] = role_hint
    if ufm_roles is not None:
        if not isinstance(ufm_roles, Mapping):
            raise DeviceStateError("ufm_roles must be mapping")
        if set(ufm_roles.keys()) <= {"primary", "secondary"}:
            for role_name, target_host in ufm_roles.items():
                validated_host = _validate_hostname(target_host, f"ufm_roles.{role_name}")
                if validated_host not in hosts:
                    raise DeviceStateError(f"ufm_roles references unknown UFM {validated_host!r}")
                explicit_by_host[validated_host] = role_name
        else:
            for host_key, role_name in ufm_roles.items():
                validated_host = _validate_hostname(host_key, "ufm_roles key")
                if validated_host not in hosts or role_name not in {"primary", "secondary"}:
                    raise DeviceStateError("ufm_roles must map configured UFM hostnames to primary/secondary")
                explicit_by_host[validated_host] = role_name

    if explicit_by_host:
        if len(explicit_by_host) == 1:
            known_host, known_role = next(iter(explicit_by_host.items()))
            other_host = hosts[1] if hosts[0] == known_host else hosts[0]
            explicit_by_host[other_host] = "secondary" if known_role == "primary" else "primary"
        if set(explicit_by_host.values()) != {"primary", "secondary"}:
            raise DeviceStateError("paired UFM nodes require one primary and one secondary")
        primary_host = next(h for h, r in explicit_by_host.items() if r == "primary")
        secondary_host = next(h for h, r in explicit_by_host.items() if r == "secondary")
    else:
        matched = [h for h in hosts if _PRIMARY_UFM_LABEL_RE.search(h.split(".", 1)[0])]
        if len(matched) != 1:
            raise DeviceStateError(
                f"cannot determine paired UFM primary automatically from {hosts!r}: "
                f"expected exactly 1 primary label match, got {len(matched)} ({matched})"
            )
        primary_host = matched[0]
        secondary_host = hosts[1] if hosts[0] == primary_host else hosts[0]

    resolved_nodes = [
        (host, "primary" if host == primary_host else "secondary", reachable, init_reason)
        for host, _hint, reachable, init_reason in parsed
    ]
    return (
        resolved_nodes,
        {"mode": "ha", "primary": primary_host, "secondary": secondary_host},
    )


def create_initial_device_state(
    *,
    ib_devices: Iterable[str | Mapping[str, object]] = (),
    ufm_devices: Iterable[str | tuple[str, str] | Mapping[str, object]] = (),
    ufm_roles: Mapping[str, str] | None = None,
    run_id: str | None = None,
    config_mode: str = "patch",
    now: str | int | float | datetime | None = None,
) -> dict[str, object]:
    """Build a fresh, validated device-state document for IB switches and UFM."""
    timestamp = utc_now_iso(now)
    validated_mode = _validate_config_mode(config_mode)
    if run_id is not None and (type(run_id) is not str or not run_id.strip() or "\x00" in run_id):
        raise DeviceStateError("run_id must be a non-empty string when provided")

    devices: dict[str, dict[str, object]] = {}
    seen_folded: set[str] = set()

    for item in ib_devices:
        reachable = True
        init_reason = ""
        in_scope = True
        raw_mac: object = ""
        raw_sn: object = ""
        raw_id_mode: object = None
        raw_bound: object = None
        if isinstance(item, str):
            host = _validate_hostname(item, "IB hostname")
        elif isinstance(item, Mapping):
            host = _validate_hostname(item.get("hostname"), "IB hostname")
            if "reachable" in item:
                if type(item["reachable"]) is not bool:
                    raise DeviceStateError("IB reachable flag must be boolean")
                reachable = item["reachable"]
            if "in_scope" in item:
                if type(item["in_scope"]) is not bool:
                    raise DeviceStateError("IB in_scope flag must be boolean")
                in_scope = item["in_scope"]
            init_reason = _validate_reason(item.get("reason"))
            raw_mac = item.get("eth0_mac", "")
            raw_sn = item.get("sn", "")
            raw_id_mode = item.get("identity_mode")
            raw_bound = item.get("bound_identity")
        else:
            raise DeviceStateError("invalid IB device specification")
        folded = host.casefold()
        if folded in seen_folded:
            raise DeviceStateError(f"duplicate device hostname: {host}")
        seen_folded.add(folded)
        bound = (
            _normalize_bound_identity(raw_bound, family=FAMILY_IB)
            if raw_bound is not None
            else make_bound_identity(
                eth0_mac=raw_mac,
                sn=raw_sn,
                family=FAMILY_IB,
                identity_mode=raw_id_mode,
            )
        )
        first_state = STATE_READY if reachable else STATE_NOT_READY
        stages = {
            stage: _make_stage_entry(
                first_state if idx == 0 else STATE_NOT_READY,
                updated_at=timestamp,
                reason=init_reason if idx == 0 else "",
            )
            for idx, stage in enumerate(IB_STAGES)
        }
        devices[host] = {
            "family": FAMILY_IB,
            "in_scope": in_scope,
            "bound_identity": bound,
            "stages": stages,
        }

    ufm_raw_list = list(ufm_devices)
    ufm_meta_by_folded: dict[str, Mapping[str, object]] = {}
    for item in ufm_raw_list:
        if isinstance(item, Mapping) and isinstance(item.get("hostname"), str):
            ufm_meta_by_folded[item["hostname"].strip().casefold()] = item

    ufm_nodes, ufm_cluster = _resolve_ufm_cluster(ufm_raw_list, ufm_roles)
    is_single_ufm = ufm_cluster["mode"] == "single"
    for host, role, reachable, init_reason in ufm_nodes:
        folded = host.casefold()
        if folded in seen_folded:
            raise DeviceStateError(f"duplicate device hostname across families: {host}")
        seen_folded.add(folded)
        raw_meta = ufm_meta_by_folded.get(folded, {})
        ufm_in_scope = True
        if "in_scope" in raw_meta:
            if type(raw_meta["in_scope"]) is not bool:
                raise DeviceStateError("UFM in_scope flag must be boolean")
            ufm_in_scope = raw_meta["in_scope"]
        bound_ufm = (
            _normalize_bound_identity(
                raw_meta["bound_identity"], family=FAMILY_UFM, ufm_role_hint=role
            )
            if raw_meta.get("bound_identity") is not None
            else make_bound_identity(
                eth0_mac=raw_meta.get("eth0_mac", ""),
                sn=raw_meta.get("sn", ""),
                ufm_role=role if role in {"primary", "secondary"} else None,
                family=FAMILY_UFM,
                identity_mode=raw_meta.get("identity_mode"),
            )
        )
        first_state = STATE_READY if reachable else STATE_NOT_READY
        stages = {}
        for idx, stage in enumerate(UFM_STAGES):
            if idx == 0:
                stages[stage] = _make_stage_entry(
                    first_state, updated_at=timestamp, reason=init_reason
                )
            elif stage == "ha" and is_single_ufm:
                stages[stage] = _make_stage_entry(
                    STATE_FINISHED,
                    updated_at=timestamp,
                    reason=SINGLE_NODE_HA_REASON,
                    verified_component_evidence={"status": "single_node_not_required"},
                )
            else:
                stages[stage] = _make_stage_entry(STATE_NOT_READY, updated_at=timestamp)
        devices[host] = {
            "family": FAMILY_UFM,
            "role": role,
            "in_scope": ufm_in_scope,
            "bound_identity": bound_ufm,
            "stages": stages,
        }

    document: dict[str, object] = {
        "schema_version": STATE_SCHEMA_VERSION,
        "updated_at": timestamp,
        "run_id": run_id,
        "config_mode": validated_mode,
        "ufm_cluster": ufm_cluster,
        "devices": devices,
    }
    return validate_device_state(document)


def reconcile_stage_gates(
    document: dict[str, object],
    *,
    now: str | int | float | datetime | None = None,
) -> dict[str, object]:
    """Enforce sequential stage unlocking and two-node UFM HA readiness gate."""
    timestamp = utc_now_iso(now)
    devices = document.get("devices")
    if not isinstance(devices, dict):
        raise DeviceStateError("devices must be mapping")

    # 1. Reconcile IB switches sequentially.
    for _host, entry in devices.items():
        if entry.get("family") != FAMILY_IB:
            continue
        stages = entry["stages"]
        any_prior_manual = False
        all_prior_finished = True
        for stage_name in IB_STAGES:
            stage = stages[stage_name]
            state = stage["state"]
            if any_prior_manual or not all_prior_finished:
                if state in {STATE_READY, STATE_IN_PROGRESS, STATE_FINISHED}:
                    if state == STATE_FINISHED:
                        stage["reason"] = ""
                        stage["attempts"] = 0
                    stage["state"] = STATE_NOT_READY
                    stage["next_at"] = None
                    stage["updated_at"] = timestamp
            else:
                if state == STATE_NOT_READY and stage_name != IB_STAGES[0]:
                    stage["state"] = STATE_READY
                    stage["updated_at"] = timestamp
            current_state = stage["state"]
            if current_state == STATE_MANUAL:
                any_prior_manual = True
            if current_state != STATE_FINISHED:
                all_prior_finished = False

    # 2. Reconcile UFM nodes (single-node vs 2-node HA pair).
    ufm_entries = [
        (host, entry) for host, entry in devices.items() if entry.get("family") == FAMILY_UFM
    ]
    ufm_cluster = document.get("ufm_cluster")
    mode = ufm_cluster.get("mode") if isinstance(ufm_cluster, dict) else None
    if mode is None:
        if len(ufm_entries) == 0:
            mode = "none"
        elif len(ufm_entries) == 1:
            mode = "single"
        else:
            mode = "ha"

    if mode == "single":
        for _host, entry in ufm_entries:
            stages = entry["stages"]
            cfg_state = stages["config"]["state"]
            upg = stages["upgrade"]
            ha = stages["ha"]
            col = stages["collect"]
            if cfg_state == STATE_FINISHED:
                if upg["state"] == STATE_NOT_READY:
                    upg["state"] = STATE_READY
                    upg["updated_at"] = timestamp
            elif upg["state"] in {STATE_READY, STATE_IN_PROGRESS, STATE_FINISHED}:
                if upg["state"] == STATE_FINISHED:
                    upg["reason"] = ""
                    upg["attempts"] = 0
                upg["state"] = STATE_NOT_READY
                upg["next_at"] = None
                upg["updated_at"] = timestamp
            if ha["state"] != STATE_FINISHED:
                ha["state"] = STATE_FINISHED
                ha["reason"] = ha["reason"] or SINGLE_NODE_HA_REASON
                ha["updated_at"] = timestamp
            if (
                cfg_state == STATE_FINISHED
                and upg["state"] == STATE_FINISHED
                and ha["state"] == STATE_FINISHED
            ):
                if col["state"] == STATE_NOT_READY:
                    col["state"] = STATE_READY
                    col["updated_at"] = timestamp
            elif col["state"] in {STATE_READY, STATE_IN_PROGRESS, STATE_FINISHED}:
                if col["state"] == STATE_FINISHED:
                    col["reason"] = ""
                    col["attempts"] = 0
                col["state"] = STATE_NOT_READY
                col["next_at"] = None
                col["updated_at"] = timestamp
    elif mode == "ha" and len(ufm_entries) == 2:
        # Step 2a: individual config -> upgrade progression per node.
        manual_pre_ha: list[tuple[str, str]] = []
        both_pre_ha_finished = True
        for host, entry in ufm_entries:
            stages = entry["stages"]
            cfg_state = stages["config"]["state"]
            upg = stages["upgrade"]
            if cfg_state == STATE_FINISHED:
                if upg["state"] == STATE_NOT_READY:
                    upg["state"] = STATE_READY
                    upg["updated_at"] = timestamp
            elif upg["state"] in {STATE_READY, STATE_IN_PROGRESS, STATE_FINISHED}:
                if upg["state"] == STATE_FINISHED:
                    upg["reason"] = ""
                    upg["attempts"] = 0
                upg["state"] = STATE_NOT_READY
                upg["next_at"] = None
                upg["updated_at"] = timestamp

            if cfg_state == STATE_MANUAL:
                manual_pre_ha.append((host, "config"))
            elif upg["state"] == STATE_MANUAL:
                manual_pre_ha.append((host, "upgrade"))

            if cfg_state != STATE_FINISHED or upg["state"] != STATE_FINISHED:
                both_pre_ha_finished = False

        # Step 2b: paired HA gate across primary and secondary.
        for host, entry in ufm_entries:
            ha = entry["stages"]["ha"]
            if not both_pre_ha_finished and ha["state"] == STATE_FINISHED:
                ha["state"] = STATE_NOT_READY
                ha["reason"] = ""
                ha["attempts"] = 0
                ha["next_at"] = None
                ha.pop("peer_blocked", None)
                ha["updated_at"] = timestamp
            if manual_pre_ha:
                if ha["state"] != STATE_FINISHED and (
                    ha["state"] != STATE_MANUAL or ha.get("peer_blocked")
                ):
                    blocker_host, blocker_stage = manual_pre_ha[0]
                    ha["state"] = STATE_MANUAL
                    if blocker_host == host:
                        ha["reason"] = f"blocked: {host} {blocker_stage} requires manual intervention"
                    else:
                        ha["reason"] = (
                            f"blocked: paired UFM {blocker_host} {blocker_stage} "
                            "requires manual intervention"
                        )
                    ha["peer_blocked"] = True
                    ha["updated_at"] = timestamp
            else:
                if ha.get("peer_blocked"):
                    ha.pop("peer_blocked", None)
                    ha["state"] = STATE_NOT_READY
                    ha["reason"] = ""
                    ha["updated_at"] = timestamp
                if both_pre_ha_finished:
                    if ha["state"] == STATE_NOT_READY:
                        ha["state"] = STATE_READY
                        ha["updated_at"] = timestamp
                else:
                    if ha["state"] in {STATE_READY, STATE_IN_PROGRESS}:
                        ha["state"] = STATE_NOT_READY
                        ha["updated_at"] = timestamp

        # Step 2c: collect unlocks per node once config, upgrade, and ha are all finished.
        for _host, entry in ufm_entries:
            stages = entry["stages"]
            col = stages["collect"]
            if (
                stages["config"]["state"] == STATE_FINISHED
                and stages["upgrade"]["state"] == STATE_FINISHED
                and stages["ha"]["state"] == STATE_FINISHED
            ):
                if col["state"] == STATE_NOT_READY:
                    col["state"] = STATE_READY
                    col["updated_at"] = timestamp
            elif col["state"] in {STATE_READY, STATE_IN_PROGRESS, STATE_FINISHED}:
                if col["state"] == STATE_FINISHED:
                    col["reason"] = ""
                    col["attempts"] = 0
                col["state"] = STATE_NOT_READY
                col["next_at"] = None
                col["updated_at"] = timestamp

    document["updated_at"] = timestamp
    return document


def validate_device_state(document: object) -> dict[str, object]:
    """Validate a complete device-state document and return a normalized copy."""
    if not isinstance(document, Mapping):
        raise DeviceStateError("device-state document must be a JSON object")
    allowed_top = {
        "schema_version",
        "updated_at",
        "run_id",
        "config_mode",
        "ufm_cluster",
        "next_collect_at",
        "devices",
    }
    unknown_top = set(document.keys()) - allowed_top
    if unknown_top:
        raise DeviceStateError(f"unsupported top-level fields: {sorted(unknown_top)}")

    schema_version = document.get("schema_version")
    if type(schema_version) is not int or schema_version not in SUPPORTED_STATE_SCHEMA_VERSIONS:
        raise DeviceStateError(f"unsupported schema_version: {schema_version!r}")
    is_v2_doc = schema_version == STATE_SCHEMA_VERSION

    updated_at = utc_now_iso(document.get("updated_at"))
    run_id = document.get("run_id")
    if run_id is not None and (type(run_id) is not str or not run_id.strip() or "\x00" in run_id):
        raise DeviceStateError("invalid run_id")
    config_mode = _validate_config_mode(document.get("config_mode", "patch"))
    next_collect_raw = document.get("next_collect_at")
    next_collect_at = None if next_collect_raw is None else utc_now_iso(next_collect_raw)

    raw_devices = document.get("devices")
    if not isinstance(raw_devices, Mapping):
        raise DeviceStateError("devices must be mapping")

    normalized_devices: dict[str, dict[str, object]] = {}
    seen_folded: set[str] = set()
    ufm_by_host: dict[str, dict[str, object]] = {}

    for raw_host, raw_entry in raw_devices.items():
        host = _validate_hostname(raw_host)
        folded = host.casefold()
        if folded in seen_folded:
            raise DeviceStateError(f"case-insensitive duplicate hostname: {host}")
        seen_folded.add(folded)
        if not isinstance(raw_entry, Mapping):
            raise DeviceStateError(f"device entry for {host} must be mapping")
        allowed_dev = {"family", "role", "in_scope", "bound_identity", "stages"}
        if set(raw_entry.keys()) - allowed_dev:
            raise DeviceStateError(f"device {host} contains unsupported fields")

        family = _normalize_family(raw_entry.get("family"))
        in_scope = raw_entry.get("in_scope", True)
        if type(in_scope) is not bool:
            raise DeviceStateError(f"device {host} in_scope must be boolean")

        role: str | None = None
        if family == FAMILY_UFM:
            raw_role = raw_entry.get("role")
            if type(raw_role) is not str or raw_role not in UFM_ROLES:
                raise DeviceStateError(f"invalid UFM role {raw_role!r} for {host}")
            role = raw_role
        elif "role" in raw_entry and raw_entry["role"] is not None:
            raise DeviceStateError(f"IB device {host} must not declare UFM role")

        raw_bound = raw_entry.get("bound_identity")
        norm_bound: dict[str, object] | None = None
        if raw_bound is not None:
            norm_bound = _normalize_bound_identity(
                raw_bound, family=family, ufm_role_hint=role
            )
        elif is_v2_doc:
            norm_bound = make_bound_identity(
                family=family,
                ufm_role=role if (family == FAMILY_UFM and role in {"primary", "secondary"}) else None,
            )

        expected_stages = FAMILY_STAGES[family]
        raw_stages = raw_entry.get("stages")
        if not isinstance(raw_stages, Mapping) or set(raw_stages.keys()) != set(expected_stages):
            raise DeviceStateError(f"device {host} stages must match {expected_stages}")

        normalized_stages: dict[str, dict[str, object]] = {}
        for stage_name in expected_stages:
            raw_stage = raw_stages[stage_name]
            if not isinstance(raw_stage, Mapping):
                raise DeviceStateError(f"device {host}.{stage_name} must be mapping")
            allowed_stage = {
                "state",
                "updated_at",
                "reason",
                "attempts",
                "next_at",
                "mode",
                "peer_blocked",
                "last",
                "completed_target_version",
                "verified_component_evidence",
                "recheck_required",
            }
            if set(raw_stage.keys()) - allowed_stage:
                raise DeviceStateError(f"device {host}.{stage_name} has unsupported fields")
            state = raw_stage.get("state")
            if type(state) is not str or state not in STAGE_STATES:
                raise DeviceStateError(f"invalid state {state!r} for {host}.{stage_name}")
            attempts = raw_stage.get("attempts", 0)
            if type(attempts) is not int or attempts < 0:
                raise DeviceStateError(f"invalid attempts for {host}.{stage_name}")
            stage_ts = utc_now_iso(raw_stage.get("updated_at", updated_at))
            reason = _validate_reason(raw_stage.get("reason", ""))
            raw_next = raw_stage.get("next_at")
            next_at = None if raw_next is None else utc_now_iso(raw_next)
            raw_mode = raw_stage.get("mode")
            mode = None if raw_mode is None else _validate_config_mode(raw_mode)
            if mode is not None and stage_name != "initial_setup":
                raise DeviceStateError("stage mode is only valid on initial_setup")
            peer_blocked = raw_stage.get("peer_blocked", False)
            if type(peer_blocked) is not bool:
                raise DeviceStateError("peer_blocked must be boolean")
            if peer_blocked and (family != FAMILY_UFM or stage_name != "ha"):
                raise DeviceStateError("peer_blocked is only valid on UFM ha stage")
            raw_last = raw_stage.get("last")
            if raw_last is not None and not isinstance(raw_last, Mapping):
                raise DeviceStateError("stage last record must be mapping or null")
            completed_ver = _validate_target_version(raw_stage.get("completed_target_version"))
            comp_evidence = _validate_component_evidence(raw_stage.get("verified_component_evidence"))
            recheck_req = raw_stage.get("recheck_required", False)
            if type(recheck_req) is not bool:
                raise DeviceStateError("recheck_required must be boolean")
            has_any_v2_stage_key = any(
                k in raw_stage
                for k in ("completed_target_version", "verified_component_evidence", "recheck_required")
            )
            normalized_stages[stage_name] = _make_stage_entry(
                state,
                updated_at=stage_ts,
                reason=reason,
                attempts=attempts,
                next_at=next_at,
                mode=mode,
                peer_blocked=peer_blocked,
                last=raw_last,
                completed_target_version=completed_ver,
                verified_component_evidence=comp_evidence,
                recheck_required=recheck_req,
                include_v2_fields=(is_v2_doc or has_any_v2_stage_key),
            )

        dev_record: dict[str, object] = {
            "family": family,
            "in_scope": in_scope,
            "stages": normalized_stages,
        }
        if norm_bound is not None:
            dev_record["bound_identity"] = norm_bound
        if family == FAMILY_UFM:
            assert role is not None
            dev_record["role"] = role
            ufm_by_host[host] = dev_record

        normalized_devices[host] = dev_record

    # Validate UFM cluster metadata & two-node HA gate invariant.
    if len(ufm_by_host) > 2:
        raise DeviceStateError("UFM supports at most 2 nodes in device-state")
    raw_cluster = document.get("ufm_cluster")
    is_single_ufm = len(ufm_by_host) == 1
    if len(ufm_by_host) == 0:
        ufm_cluster = {"mode": "none", "primary": None, "secondary": None}
    elif is_single_ufm:
        only_host = next(iter(ufm_by_host))
        ufm_cluster = {"mode": "single", "primary": only_host, "secondary": None}
    else:
        primaries = [h for h, d in ufm_by_host.items() if d["role"] == "primary"]
        secondaries = [h for h, d in ufm_by_host.items() if d["role"] == "secondary"]
        if len(primaries) != 1 or len(secondaries) != 1:
            raise DeviceStateError("two-node UFM state requires one primary and one secondary")
        ufm_cluster = {"mode": "ha", "primary": primaries[0], "secondary": secondaries[0]}
        both_ready_for_ha = all(
            d["stages"]["config"]["state"] == STATE_FINISHED
            and d["stages"]["upgrade"]["state"] == STATE_FINISHED
            for d in ufm_by_host.values()
        )
        for host, dev in ufm_by_host.items():
            ha_state = dev["stages"]["ha"]["state"]
            if ha_state in {STATE_READY, STATE_IN_PROGRESS, STATE_FINISHED} and not both_ready_for_ha:
                raise DeviceStateError(
                    f"UFM {host}.ha cannot be {ha_state} until both primary and secondary "
                    "finish config and upgrade"
                )
    if raw_cluster is not None:
        if not isinstance(raw_cluster, Mapping):
            raise DeviceStateError("ufm_cluster must be mapping")
        if raw_cluster.get("mode") not in {None, ufm_cluster["mode"]}:
            raise DeviceStateError("ufm_cluster.mode disagrees with UFM device entries")

    # Validate stage-chain order invariants per device (including STATE_FINISHED).
    for host, dev_record in normalized_devices.items():
        dev_family = str(dev_record["family"])
        expected_stages = FAMILY_STAGES[dev_family]
        dev_stages = dev_record["stages"]
        assert isinstance(dev_stages, dict)
        for idx, stage_name in enumerate(expected_stages):
            st = dev_stages[stage_name]["state"]
            if st in {STATE_READY, STATE_IN_PROGRESS, STATE_FINISHED} and idx > 0:
                if (
                    dev_family == FAMILY_UFM
                    and stage_name == "ha"
                    and is_single_ufm
                    and st == STATE_FINISHED
                ):
                    continue
                prior_names = expected_stages[:idx]
                if any(dev_stages[p]["state"] != STATE_FINISHED for p in prior_names):
                    raise DeviceStateError(
                        f"device {host}.{stage_name} cannot be {st} before prior stages finish"
                    )

    normalized_doc: dict[str, object] = {
        "schema_version": schema_version,
        "updated_at": updated_at,
        "run_id": run_id,
        "config_mode": config_mode,
        "ufm_cluster": ufm_cluster,
        "devices": normalized_devices,
    }
    if next_collect_at is not None:
        normalized_doc["next_collect_at"] = next_collect_at
    return normalized_doc


def load_device_state(project_dir: str | os.PathLike[str]) -> dict[str, object] | None:
    """Read and validate <project>/99-output-bringup/device-state.json, or return None if absent."""
    resolved_dir = _resolve_validated_bringup_dir(project_dir, create=False)
    if resolved_dir is None:
        return None
    path = resolved_dir / DEVICE_STATE_FILENAME
    if not os.path.lexists(path):
        return None
    try:
        st_before = path.lstat()
    except OSError as exc:
        raise DeviceStateError(f"cannot stat {path}: {exc}") from exc
    if stat.S_ISLNK(st_before.st_mode) or not stat.S_ISREG(st_before.st_mode):
        raise DeviceStateError(f"device-state.json must be a regular non-symlink file: {path}")
    if st_before.st_size > MAX_STATE_FILE_BYTES:
        raise DeviceStateError(f"device-state.json exceeds size limit: {path}")

    flags = (
        os.O_RDONLY
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise DeviceStateError(f"cannot open {path}: {exc}") from exc
    try:
        st_open = os.fstat(fd)
        if not stat.S_ISREG(st_open.st_mode) or st_open.st_size > MAX_STATE_FILE_BYTES:
            raise DeviceStateError(f"unsafe device-state.json descriptor: {path}")
        chunks: list[bytes] = []
        remaining = MAX_STATE_FILE_BYTES + 1
        while remaining > 0:
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw_bytes = b"".join(chunks)
        if len(raw_bytes) > MAX_STATE_FILE_BYTES:
            raise DeviceStateError(f"device-state.json grew beyond size limit: {path}")
    finally:
        os.close(fd)

    try:
        decoded = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise DeviceStateError(f"corrupt device-state.json in {path}: {exc}") from exc
    return validate_device_state(decoded)


def _upgrade_doc_to_v2_envelope(document: Mapping[str, object]) -> dict[str, object]:
    """Ensure document carries `schema_version: 2` and normalized v2 device/stage keys."""
    validated = validate_device_state(document)
    if validated["schema_version"] == STATE_SCHEMA_VERSION:
        return validated
    upgraded = copy.deepcopy(validated)
    upgraded["schema_version"] = STATE_SCHEMA_VERSION
    return validate_device_state(upgraded)


def write_device_state(
    project_dir: str | os.PathLike[str],
    document: Mapping[str, object],
    *,
    mode: int = 0o600,
) -> Path:
    """Atomically write validated v2 device-state.json via same-dir temp + fsync + os.replace."""
    if type(mode) is not int or (mode & 0o022) != 0 or (mode & 0o600) != 0o600:
        raise DeviceStateError(f"unsafe file mode for device-state.json: {oct(mode) if type(mode) is int else mode!r}")
    validated = _upgrade_doc_to_v2_envelope(document)
    payload = (json.dumps(validated, ensure_ascii=False, indent=2) + "\n").encode("utf-8")

    resolved_dir = _ensure_bringup_dir(project_dir)
    target = resolved_dir / DEVICE_STATE_FILENAME
    if os.path.lexists(target):
        existing_stat = target.lstat()
        if stat.S_ISLNK(existing_stat.st_mode) or not stat.S_ISREG(existing_stat.st_mode):
            raise DeviceStateError(f"refusing to overwrite non-regular target: {target}")

    fd, tmp_name = tempfile.mkstemp(
        prefix=".device-state.",
        suffix=".tmp",
        dir=str(resolved_dir),
    )
    tmp_path = Path(tmp_name)
    try:
        os.fchmod(fd, mode)
        view = memoryview(payload)
        written = 0
        while written < len(view):
            written += os.write(fd, view[written:])
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp_path, target)
    except BaseException:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise

    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        dir_fd = os.open(resolved_dir, dir_flags)
    except OSError:
        dir_fd = -1
    if dir_fd >= 0:
        try:
            os.fsync(dir_fd)
        except OSError:
            pass
        finally:
            os.close(dir_fd)
    return device_state_path(project_dir)


def update_stage_state(
    document: Mapping[str, object],
    hostname: str,
    stage: str,
    state: str,
    *,
    reason: str | None = None,
    increment_attempts: bool = False,
    attempts: int | None = None,
    next_at: object = _UNSET,
    mode: str | None = None,
    last: Mapping[str, object] | None = _UNSET,
    completed_target_version: object = _UNSET,
    verified_component_evidence: object = _UNSET,
    recheck_required: object = _UNSET,
    bound_identity: object = _UNSET,
    now: str | int | float | datetime | None = None,
) -> dict[str, object]:
    """Return a validated updated v2 document after transitioning one device stage and reconciling gates."""
    working = _upgrade_doc_to_v2_envelope(document)
    validated_host = _validate_hostname(hostname)
    devices = working["devices"]
    assert isinstance(devices, dict)
    if validated_host not in devices:
        matched = next((h for h in devices if h.casefold() == validated_host.casefold()), None)
        if matched is None:
            raise DeviceStateError(f"unknown device hostname: {validated_host}")
        validated_host = matched

    if type(state) is not str or state not in STAGE_STATES:
        raise DeviceStateError(f"unsupported stage state: {state!r}")
    if type(increment_attempts) is not bool:
        raise DeviceStateError("increment_attempts must be boolean")

    dev = devices[validated_host]
    family = str(dev["family"])
    expected_stages = FAMILY_STAGES[family]
    if stage not in expected_stages:
        raise DeviceStateError(f"stage {stage!r} is invalid for family {family!r}")

    if state in {STATE_READY, STATE_IN_PROGRESS, STATE_FINISHED}:
        stage_idx = expected_stages.index(stage)
        is_single_ufm = working["ufm_cluster"]["mode"] == "single"  # type: ignore[index]
        if stage_idx > 0 and not (
            family == FAMILY_UFM and stage == "ha" and is_single_ufm and state == STATE_FINISHED
        ):
            prior_names = expected_stages[:stage_idx]
            if any(dev["stages"][p]["state"] != STATE_FINISHED for p in prior_names):
                raise DeviceStateError(
                    f"device {validated_host}.{stage} cannot be {state} before prior stages finish"
                )
        if family == FAMILY_UFM and stage == "ha" and not is_single_ufm:
            ufm_peers = [d for d in devices.values() if d["family"] == FAMILY_UFM]
            if any(
                d["stages"]["config"]["state"] != STATE_FINISHED
                or d["stages"]["upgrade"]["state"] != STATE_FINISHED
                for d in ufm_peers
            ):
                raise DeviceStateError(
                    f"UFM {validated_host}.ha cannot be {state} until both primary and secondary "
                    "finish config and upgrade"
                )

    if bound_identity is not _UNSET and bound_identity is not None:
        dev["bound_identity"] = _normalize_bound_identity(
            bound_identity, family=family, ufm_role_hint=dev.get("role")
        )

    timestamp = utc_now_iso(now)
    stage_entry = dev["stages"][stage]
    stage_entry["state"] = state
    stage_entry["updated_at"] = timestamp
    stage_entry.pop("peer_blocked", None)

    if reason is not None:
        stage_entry["reason"] = _validate_reason(reason)
    if attempts is not None:
        if type(attempts) is not int or attempts < 0:
            raise DeviceStateError("attempts must be non-negative integer")
        stage_entry["attempts"] = attempts
    elif increment_attempts:
        stage_entry["attempts"] = int(stage_entry["attempts"]) + 1

    if next_at is not _UNSET:
        stage_entry["next_at"] = None if next_at is None else utc_now_iso(next_at)  # type: ignore[arg-type]
    elif state in {STATE_FINISHED, STATE_MANUAL, STATE_IN_PROGRESS}:
        stage_entry["next_at"] = None

    if mode is not None:
        if stage != "initial_setup":
            raise DeviceStateError("mode can only be recorded on initial_setup")
        stage_entry["mode"] = _validate_config_mode(mode)

    if last is not _UNSET:
        if last is None:
            stage_entry.pop("last", None)
        elif isinstance(last, Mapping):
            stage_entry["last"] = dict(last)
        else:
            raise DeviceStateError("last must be mapping or None")

    if completed_target_version is not _UNSET:
        stage_entry["completed_target_version"] = _validate_target_version(completed_target_version)

    if verified_component_evidence is not _UNSET:
        stage_entry["verified_component_evidence"] = _validate_component_evidence(
            verified_component_evidence
        )

    if recheck_required is not _UNSET:
        if type(recheck_required) is not bool:
            raise DeviceStateError("recheck_required must be boolean")
        stage_entry["recheck_required"] = recheck_required
    elif state == STATE_FINISHED:
        stage_entry["recheck_required"] = False

    reconcile_stage_gates(working, now=timestamp)
    return validate_device_state(working)


def ready_devices_for_stage(
    document: Mapping[str, object],
    family: str,
    stage: str,
    *,
    now: str | int | float | datetime | None = None,
) -> list[str]:
    """Return ordered in-scope hostnames ready to execute *stage* as of *now*."""
    validated = validate_device_state(document)
    norm_family = _normalize_family(family)
    expected_stages = FAMILY_STAGES[norm_family]
    if stage not in expected_stages:
        raise DeviceStateError(f"stage {stage!r} does not belong to family {norm_family!r}")

    now_epoch = _parse_timestamp_epoch(utc_now_iso(now))
    stage_idx = expected_stages.index(stage)
    prior_stages = expected_stages[:stage_idx]

    selected: list[str] = []
    devices = validated["devices"]
    assert isinstance(devices, dict)
    for host, entry in devices.items():
        if entry["family"] != norm_family or not entry.get("in_scope", True):
            continue
        stages = entry["stages"]
        if any(stages[p]["state"] != STATE_FINISHED for p in prior_stages):
            continue
        current = stages[stage]
        if current["state"] != STATE_READY:
            continue
        next_at = current.get("next_at")
        if next_at is not None and _parse_timestamp_epoch(next_at) > now_epoch:
            continue
        selected.append(host)
    return selected


def is_device_completed(device_entry: Mapping[str, object]) -> bool:
    """Return True iff every stage of *device_entry* is finished and does not require recheck."""
    stages = device_entry.get("stages")
    if not isinstance(stages, Mapping) or not stages:
        return False
    return all(
        isinstance(item, Mapping)
        and item.get("state") == STATE_FINISHED
        and not bool(item.get("recheck_required", False))
        for item in stages.values()
    )


def is_device_terminal(device_entry: Mapping[str, object]) -> bool:
    """Return True iff the device completed all stages or halted in manual."""
    if is_device_completed(device_entry):
        return True
    stages = device_entry.get("stages")
    if not isinstance(stages, Mapping):
        return False
    return any(
        isinstance(item, Mapping) and item.get("state") == STATE_MANUAL
        for item in stages.values()
    )


def is_all_terminal(document: Mapping[str, object]) -> bool:
    """Return True iff all in-scope devices in *document* have reached a terminal state."""
    validated = validate_device_state(document)
    devices = validated["devices"]
    assert isinstance(devices, dict)
    in_scope_entries = [entry for entry in devices.values() if entry.get("in_scope", True)]
    return all(is_device_terminal(entry) for entry in in_scope_entries)


def reconcile_for_rerun(
    document: Mapping[str, object],
    *,
    config_mode: str = "patch",
    factory_reset_devices: Iterable[str] = (),
    retry_manual_devices: Iterable[str] = (),
    ib_devices: Iterable[str | Mapping[str, object]] | None = None,
    ufm_devices: Iterable[str | tuple[str, str] | Mapping[str, object]] | None = None,
    ufm_roles: Mapping[str, str] | None = None,
    device_identities: Mapping[str, Mapping[str, object]] | None = None,
    target_versions: Mapping[str, str | None] | None = None,
    now: str | int | float | datetime | None = None,
) -> dict[str, object]:
    """Reconcile legacy v1 -> v2 state, DOA/RMA identity swaps, version bumps, and interrupted stages (§6)."""
    validated_in = validate_device_state(document)
    was_v1 = validated_in["schema_version"] == LEGACY_STATE_SCHEMA_VERSION
    prev_devices_raw = copy.deepcopy(validated_in["devices"])
    assert isinstance(prev_devices_raw, dict)

    validated_mode = _validate_config_mode(config_mode)
    timestamp = utc_now_iso(now)

    working = _upgrade_doc_to_v2_envelope(validated_in)
    working["config_mode"] = validated_mode

    ident_by_folded: dict[str, Mapping[str, object]] = {}
    if device_identities is not None:
        if not isinstance(device_identities, Mapping):
            raise DeviceStateError("device_identities must be mapping")
        for raw_h, spec in device_identities.items():
            h = _validate_hostname(raw_h, "device_identities hostname")
            if not isinstance(spec, Mapping):
                raise DeviceStateError(f"device_identities[{h!r}] must be mapping")
            ident_by_folded[h.casefold()] = spec

    if ib_devices is not None or ufm_devices is not None:
        ib_list = list(ib_devices) if ib_devices is not None else []
        ufm_list = list(ufm_devices) if ufm_devices is not None else []
        for item in (*ib_list, *ufm_list):
            if isinstance(item, Mapping) and isinstance(item.get("hostname"), str):
                fk = item["hostname"].strip().casefold()
                if fk not in ident_by_folded and ("eth0_mac" in item or "sn" in item):
                    ident_by_folded[fk] = item
        fresh = create_initial_device_state(
            ib_devices=ib_list,
            ufm_devices=ufm_list,
            ufm_roles=ufm_roles,
            config_mode=validated_mode,
            now=timestamp,
        )
        merged_devs = dict(working["devices"])  # type: ignore[arg-type]
        for f_host, f_entry in fresh["devices"].items():  # type: ignore[union-attr]
            existing_key = next(
                (eh for eh in merged_devs if eh.casefold() == f_host.casefold()),
                None,
            )
            if existing_key is not None:
                merged_devs[existing_key]["in_scope"] = f_entry["in_scope"]
                if f_entry["family"] == FAMILY_UFM:
                    merged_devs[existing_key]["role"] = f_entry["role"]
            else:
                merged_devs[f_host] = f_entry
        working["devices"] = merged_devs
        if ufm_devices is not None:
            working["ufm_cluster"] = fresh["ufm_cluster"]

    norm_targets: dict[str, str | None] | None = None
    if target_versions is not None:
        if not isinstance(target_versions, Mapping):
            raise DeviceStateError("target_versions must be mapping")
        norm_targets = {
            str(k): _validate_target_version(v)
            for k, v in target_versions.items()
        }

    factory_set = {_validate_hostname(h).casefold() for h in factory_reset_devices}
    retry_manual_set = {_validate_hostname(h).casefold() for h in retry_manual_devices}
    is_single_ufm = working["ufm_cluster"]["mode"] == "single"  # type: ignore[index]
    ufm_upgrade_bumped = False

    devices = working["devices"]
    assert isinstance(devices, dict)
    for host, entry in devices.items():
        folded = host.casefold()
        family = str(entry["family"])
        stage_names = FAMILY_STAGES[family]
        stages = entry["stages"]
        assert isinstance(stages, dict)

        prev_raw = next(
            (pv for ph, pv in prev_devices_raw.items() if ph.casefold() == folded),
            None,
        )
        is_newly_added = prev_raw is None
        prev_bound = prev_raw.get("bound_identity") if isinstance(prev_raw, Mapping) else None
        expected_ufm_role = (
            entry.get("role")
            if family == FAMILY_UFM and entry.get("role") in {"primary", "secondary"}
            else None
        )

        is_rma_replaced = False
        identity_was_complete = True

        if folded in ident_by_folded:
            ident_spec = ident_by_folded[folded]
            csv_mac = _normalize_mac_value(ident_spec.get("eth0_mac", ""))
            csv_sn = _normalize_sn_value(ident_spec.get("sn", ""))
            new_bound = make_bound_identity(
                eth0_mac=csv_mac,
                sn=csv_sn,
                ufm_role=expected_ufm_role,
                family=family,
            )
            if isinstance(prev_bound, Mapping):
                b_mac = _normalize_mac_value(prev_bound.get("eth0_mac", ""))
                b_sn = _normalize_sn_value(prev_bound.get("sn", ""))
                mac_changed = bool(csv_mac and b_mac and csv_mac != b_mac)
                sn_changed = bool(csv_sn and b_sn and csv_sn != b_sn)
                disjoint_swap = (
                    (bool(b_mac) and not b_sn and not csv_mac and bool(csv_sn))
                    or (bool(b_sn) and not b_mac and not csv_sn and bool(csv_mac))
                )
                is_rma_replaced = mac_changed or sn_changed or disjoint_swap

                expected_mode = str(new_bound["identity_mode"])
                role_ok = prev_bound.get("ufm_role") == expected_ufm_role
                mode_ok = prev_bound.get("identity_mode") == expected_mode
                if expected_mode == "sn":
                    # Pure-SN requires ONLY sn (never eth0_mac)!
                    keys_ok = bool(csv_sn) and b_sn == csv_sn
                elif expected_mode == "mac":
                    keys_ok = bool(csv_mac) and b_mac == csv_mac
                elif expected_mode == "mac+sn":
                    keys_ok = bool(csv_mac and csv_sn) and b_mac == csv_mac and b_sn == csv_sn
                else:
                    keys_ok = True
                identity_was_complete = (not was_v1) and role_ok and mode_ok and keys_ok
            else:
                identity_was_complete = False
            entry["bound_identity"] = new_bound
        else:
            if isinstance(prev_bound, Mapping):
                norm_b = _normalize_bound_identity(
                    prev_bound, family=family, ufm_role_hint=entry.get("role")
                )
                entry["bound_identity"] = norm_b
                identity_was_complete = (not was_v1) and _is_bound_identity_self_complete(norm_b)
            else:
                entry["bound_identity"] = make_bound_identity(
                    family=family, ufm_role=expected_ufm_role
                )
                identity_was_complete = not was_v1

        if is_newly_added:
            continue

        # Smart Re-Entry Rule 1: Factory reset or DOA/RMA hardware identity change -> reset ONLY this device!
        if folded in factory_set or is_rma_replaced:
            rma_reason = (
                "hardware identity changed in inventory (DOA/RMA re-entry)"
                if is_rma_replaced and folded not in factory_set
                else ""
            )
            for idx, sname in enumerate(stage_names):
                if family == FAMILY_UFM and sname == "ha" and is_single_ufm:
                    stages[sname] = _make_stage_entry(
                        STATE_FINISHED,
                        updated_at=timestamp,
                        reason=SINGLE_NODE_HA_REASON,
                        verified_component_evidence={"status": "single_node_not_required"},
                    )
                else:
                    stages[sname] = _make_stage_entry(
                        STATE_READY if idx == 0 else STATE_NOT_READY,
                        updated_at=timestamp,
                        reason=rma_reason if idx == 0 else "",
                    )
            continue

        reset_downstream = False
        for idx, sname in enumerate(stage_names):
            st = stages[sname]
            if reset_downstream:
                if not (family == FAMILY_UFM and sname == "ha" and is_single_ufm):
                    st["state"] = STATE_NOT_READY
                    st["next_at"] = None
                    st.pop("peer_blocked", None)
                    st["updated_at"] = timestamp
                continue

            if st["state"] == STATE_IN_PROGRESS:
                st["state"] = STATE_READY
                st["next_at"] = None
                st["updated_at"] = timestamp
                reset_downstream = True
            elif st["state"] == STATE_MANUAL and not st.get("peer_blocked") and folded in retry_manual_set:
                st["state"] = STATE_READY
                st["attempts"] = 0
                st["next_at"] = None
                st["reason"] = ""
                st["updated_at"] = timestamp
                reset_downstream = True
            elif (
                family == FAMILY_IB
                and sname == "initial_setup"
                and validated_mode == "replace"
                and st["state"] == STATE_FINISHED
                and st.get("mode") != "replace"
            ):
                st["state"] = STATE_READY
                st["next_at"] = None
                st["updated_at"] = timestamp
                reset_downstream = True

        # Smart Re-Entry Rule 2: Target version bump in 01-global.yaml (os / bios / cpld / UFM upgrade)
        if norm_targets is not None:
            for idx, sname in enumerate(stage_names):
                desired_ver: str | None = None
                if family == FAMILY_IB and sname in {"os", "bios", "cpld"}:
                    desired_ver = norm_targets.get(sname)
                elif family == FAMILY_UFM and sname == "upgrade":
                    desired_ver = (
                        norm_targets.get("ufm_upgrade")
                        if "ufm_upgrade" in norm_targets
                        else norm_targets.get("upgrade")
                    )
                if desired_ver is None:
                    continue
                st = stages[sname]
                if st["state"] != STATE_FINISHED:
                    continue
                done_ver = st.get("completed_target_version")
                ev_map = st.get("verified_component_evidence")
                was_unconfigured = (
                    str(st.get("reason") or "").startswith("not configured")
                    or (isinstance(ev_map, Mapping) and ev_map.get("status") == "not_configured")
                )
                if (
                    isinstance(done_ver, str)
                    and not _stage_versions_match(family, sname, done_ver, desired_ver)
                ) or (done_ver is None and not was_v1 and was_unconfigured):
                    old_label = done_ver or "unconfigured"
                    st["state"] = STATE_READY
                    st["attempts"] = 0
                    st["next_at"] = None
                    st["completed_target_version"] = None
                    st["verified_component_evidence"] = None
                    st["recheck_required"] = False
                    st["reason"] = f"target version changed ({old_label} -> {desired_ver})"
                    st["updated_at"] = timestamp
                    for dname in stage_names[idx + 1 :]:
                        if family == FAMILY_UFM and dname == "ha" and is_single_ufm:
                            continue
                        stages[dname]["recheck_required"] = True
                        stages[dname]["updated_at"] = timestamp
                    if family == FAMILY_UFM and not is_single_ufm:
                        ufm_upgrade_bumped = True
                    break

        # Conservative v1 -> v2 / incomplete-binding recheck flag on remaining finished stages
        for sname in stage_names:
            if family == FAMILY_UFM and sname == "ha" and is_single_ufm:
                stages[sname]["recheck_required"] = False
                if stages[sname].get("verified_component_evidence") is None:
                    stages[sname]["verified_component_evidence"] = {
                        "status": "single_node_not_required"
                    }
                continue
            st = stages[sname]
            if st["state"] != STATE_FINISHED:
                continue
            desired_ver_chk: str | None = None
            if norm_targets is not None:
                if family == FAMILY_IB and sname in {"os", "bios", "cpld"}:
                    desired_ver_chk = norm_targets.get(sname)
                elif family == FAMILY_UFM and sname == "upgrade":
                    desired_ver_chk = (
                        norm_targets.get("ufm_upgrade")
                        if "ufm_upgrade" in norm_targets
                        else norm_targets.get("upgrade")
                    )
            missing_ver_binding = (
                desired_ver_chk is not None
                and (
                    st.get("completed_target_version") is None
                    or st.get("verified_component_evidence") is None
                )
            )
            missing_v1_evidence = was_v1 and st.get("verified_component_evidence") is None
            if was_v1 or not identity_was_complete or missing_ver_binding or missing_v1_evidence:
                st["recheck_required"] = True

    if ufm_upgrade_bumped and not is_single_ufm:
        for _uhost, uentry in devices.items():
            if uentry["family"] == FAMILY_UFM:
                uentry["stages"]["ha"]["recheck_required"] = True
                uentry["stages"]["collect"]["recheck_required"] = True

    reconcile_stage_gates(working, now=timestamp)
    return validate_device_state(working)


def collectable_ib_devices_during_bringup(
    project_dir: str | os.PathLike[str],
    all_ib_hostnames: Iterable[str],
    *,
    on_warning: Callable[[str], None] | None = None,
) -> list[str]:
    """Return IB hostnames safe for switch-collection-worker while bringup may be active (BU1.5).

    - When ``.bringup.lock`` is NOT held (explicitly absent or non-blocking probe unlocked),
      returns *all_ib_hostnames* unchanged.
    - When ``.bringup.lock`` IS held (or lock probe is indeterminate), returns only devices
      that either completed all stages in ``device-state.json`` or are outside bringup's scope.
    - If ``.bringup.lock`` is held/indeterminate and ``device-state.json`` is missing or
      unreadable/corrupt, emits *on_warning* and returns ``[]`` so in-flight switches are
      never collected while bringup owns the lock.
    """
    normalized: list[str] = []
    seen: set[str] = set()
    for item in all_ib_hostnames:
        host = _validate_hostname(item, "IB target hostname")
        folded = host.casefold()
        if folded not in seen:
            seen.add(folded)
            normalized.append(host)

    running, probe_error = _probe_bringup_lock(project_dir)
    if not running:
        return normalized
    if probe_error is not None:
        if on_warning is not None:
            on_warning(f"bringup lock probe indeterminate during collection check: {probe_error}")
        return []

    try:
        state_doc = load_device_state(project_dir)
    except (DeviceStateError, OSError) as exc:
        if on_warning is not None:
            on_warning(f"bringup state unreadable during collection check: {exc}")
        return []

    if state_doc is None:
        if on_warning is not None:
            on_warning(
                "bringup lock is held but device-state.json is missing; "
                "skipping IB collection for this cycle"
            )
        return []

    devices = state_doc["devices"]
    assert isinstance(devices, dict)
    by_folded = {host.casefold(): entry for host, entry in devices.items()}

    allowed: list[str] = []
    for host in normalized:
        entry = by_folded.get(host.casefold())
        if entry is None or not entry.get("in_scope", True):
            allowed.append(host)
        elif is_device_completed(entry):
            allowed.append(host)
    return allowed


def summarize_device_state(
    document: Mapping[str, object],
    *,
    running: bool = False,
) -> dict[str, object]:
    """Produce read-only stage and device counts for CLI --status and monitor BU2."""
    validated = validate_device_state(document)
    devices = validated["devices"]
    assert isinstance(devices, dict)

    families_summary: dict[str, dict[str, object]] = {}
    for family, stage_names in FAMILY_STAGES.items():
        fam_entries = [
            entry
            for entry in devices.values()
            if entry["family"] == family and entry.get("in_scope", True)
        ]
        stage_counts: dict[str, dict[str, int]] = {}
        for sname in stage_names:
            counts = {
                "total": len(fam_entries),
                "not_ready": 0,
                "ready": 0,
                "in_progress": 0,
                "finished": 0,
                "manual": 0,
            }
            for entry in fam_entries:
                st_val = entry["stages"][sname]["state"]
                counts[st_val.replace("-", "_")] += 1
            stage_counts[sname] = counts
        completed = sum(1 for e in fam_entries if is_device_completed(e))
        manual = sum(
            1
            for e in fam_entries
            if any(s["state"] == STATE_MANUAL for s in e["stages"].values())
        )
        in_progress = sum(
            1
            for e in fam_entries
            if any(s["state"] == STATE_IN_PROGRESS for s in e["stages"].values())
        )
        families_summary[family] = {
            "total_devices": len(fam_entries),
            "completed_devices": completed,
            "in_progress_devices": in_progress,
            "manual_devices": manual,
            "pending_devices": len(fam_entries) - completed - manual,
            "stages": stage_counts,
        }

    return {
        "schema_version": int(validated["schema_version"]),  # type: ignore[arg-type]
        "running": bool(running),
        "run_id": validated.get("run_id"),
        "updated_at": validated["updated_at"],
        "config_mode": validated["config_mode"],
        "ufm_cluster": copy.deepcopy(validated["ufm_cluster"]),
        "families": families_summary,
    }


def read_bringup_progress(project_dir: str | os.PathLike[str]) -> dict[str, object] | None:
    """Read-only helper returning summarize_device_state with live lock status, or None if absent."""
    doc = load_device_state(project_dir)
    if doc is None:
        return None
    return summarize_device_state(doc, running=is_bringup_running(project_dir))


class BringupStateStore:
    """Thread-safe single-writer coordinator over <project>/99-output-bringup/device-state.json."""

    def __init__(
        self,
        project_dir: str | os.PathLike[str],
        document: Mapping[str, object],
        *,
        mode: int = 0o600,
        persist: bool = True,
    ) -> None:
        self.project_dir = Path(project_dir)
        self._mode = mode
        self._persist = bool(persist)
        self._mutex = threading.RLock()
        self._doc = validate_device_state(document)

    @classmethod
    def open_or_create(
        cls,
        project_dir: str | os.PathLike[str],
        *,
        ib_devices: Iterable[str | Mapping[str, object]] = (),
        ufm_devices: Iterable[str | tuple[str, str] | Mapping[str, object]] = (),
        ufm_roles: Mapping[str, str] | None = None,
        run_id: str | None = None,
        config_mode: str = "patch",
        now: str | int | float | datetime | None = None,
        mode: int = 0o600,
    ) -> BringupStateStore:
        existing = load_device_state(project_dir)
        if existing is None:
            doc = create_initial_device_state(
                ib_devices=ib_devices,
                ufm_devices=ufm_devices,
                ufm_roles=ufm_roles,
                run_id=run_id,
                config_mode=config_mode,
                now=now,
            )
        else:
            doc = reconcile_for_rerun(existing, config_mode=config_mode, now=now)
            if run_id is not None:
                doc["run_id"] = run_id
        store = cls(project_dir, doc, mode=mode)
        store.save()
        return store

    def snapshot(self) -> dict[str, object]:
        with self._mutex:
            return copy.deepcopy(self._doc)

    def save(self) -> Path:
        with self._mutex:
            self._doc = _upgrade_doc_to_v2_envelope(self._doc)
            return write_device_state(self.project_dir, self._doc, mode=self._mode)

    def enable_persistence(self) -> Path:
        with self._mutex:
            self._persist = True
            self._doc = _upgrade_doc_to_v2_envelope(self._doc)
            return write_device_state(self.project_dir, self._doc, mode=self._mode)

    def set_stage_state(
        self,
        hostname: str,
        stage: str,
        state: str,
        *,
        reason: str | None = None,
        increment_attempts: bool = False,
        attempts: int | None = None,
        next_at: object = _UNSET,
        mode: str | None = None,
        last: Mapping[str, object] | None = _UNSET,
        completed_target_version: object = _UNSET,
        verified_component_evidence: object = _UNSET,
        recheck_required: object = _UNSET,
        bound_identity: object = _UNSET,
        now: str | int | float | datetime | None = None,
    ) -> dict[str, object]:
        with self._mutex:
            self._doc = update_stage_state(
                self._doc,
                hostname,
                stage,
                state,
                reason=reason,
                increment_attempts=increment_attempts,
                attempts=attempts,
                next_at=next_at,
                mode=mode,
                last=last,
                completed_target_version=completed_target_version,
                verified_component_evidence=verified_component_evidence,
                recheck_required=recheck_required,
                bound_identity=bound_identity,
                now=now,
            )
            if self._persist:
                write_device_state(self.project_dir, self._doc, mode=self._mode)
            return copy.deepcopy(self._doc)

    def set_many_stage_states(
        self,
        updates: Iterable[Mapping[str, object]],
        *,
        now: str | int | float | datetime | None = None,
    ) -> dict[str, object]:
        with self._mutex:
            working = copy.deepcopy(self._doc)
            timestamp = utc_now_iso(now)
            for item in updates:
                working = update_stage_state(
                    working,
                    str(item["hostname"]),
                    str(item["stage"]),
                    str(item["state"]),
                    reason=item.get("reason"),  # type: ignore[arg-type]
                    increment_attempts=bool(item.get("increment_attempts", False)),
                    attempts=item.get("attempts"),  # type: ignore[arg-type]
                    next_at=item.get("next_at", _UNSET),
                    mode=item.get("mode"),  # type: ignore[arg-type]
                    last=item.get("last", _UNSET),  # type: ignore[arg-type]
                    completed_target_version=item.get("completed_target_version", _UNSET),
                    verified_component_evidence=item.get("verified_component_evidence", _UNSET),
                    recheck_required=item.get("recheck_required", _UNSET),
                    bound_identity=item.get("bound_identity", _UNSET),
                    now=item.get("now", timestamp),  # type: ignore[arg-type]
                )
            self._doc = working
            if self._persist:
                write_device_state(self.project_dir, self._doc, mode=self._mode)
            return copy.deepcopy(self._doc)

    def ready_devices(
        self,
        family: str,
        stage: str,
        *,
        now: str | int | float | datetime | None = None,
    ) -> list[str]:
        with self._mutex:
            return ready_devices_for_stage(self._doc, family, stage, now=now)

    def summary(self) -> dict[str, object]:
        with self._mutex:
            return summarize_device_state(
                self._doc,
                running=is_bringup_running(self.project_dir),
            )
