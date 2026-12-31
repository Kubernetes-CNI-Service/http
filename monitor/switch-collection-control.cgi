#!/usr/bin/env python3
"""Restricted CGI endpoint for the independent Switch Status collector."""

import copy
import errno
import fcntl
import hashlib
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import secrets
import socket
import stat
import sys
import time
from urllib.parse import parse_qs
import uuid


# This CGI is installed as one byte-identical standalone file under
# /usr/lib/cgi-bin.  These deployment-contract limits remain explicit local
# literals; tests bind them to `project_contract` and `auto_schedule_contract`.
MIN_CONTINUOUS_INTERVAL_MINUTES = 10
MAX_CONTINUOUS_INTERVAL_MINUTES = 240
MIN_CONTINUOUS_BACKUP_INTERVAL_MINUTES = 60
MAX_CONTINUOUS_BACKUP_INTERVAL_MINUTES = 1440

DEVICE_INTERVAL_MIN_HOURS = 1
DEVICE_INTERVAL_MAX_HOURS = 24
DEVICE_INTERVAL_DEFAULT_HOURS = 1

LINK_INTERVAL_MIN_MINUTES = 20
LINK_INTERVAL_MAX_MINUTES = 360
LINK_INTERVAL_DEFAULT_MINUTES = 30

CONFIG_INTERVAL_MIN_HOURS = 1
CONFIG_INTERVAL_MAX_HOURS = 24
CONFIG_INTERVAL_DEFAULT_HOURS = 12

AUTO_CATEGORIES = ("device", "link", "config")
AUTO_STATUS_VALUES = ("Paused", "Scheduled", "Running")
PLATFORM_PASSWORD_FIELDS = ("eth", "spx", "ib", "nvl")
MAX_PASSWORD_UTF8_BYTES = 256
MAX_CONTROL_POST_BODY_BYTES = 16_384
MAX_MEMORY_IPC_BYTES = 16_384

ACK_WAIT_TIMEOUT_SECONDS = 1.2
ACK_POLL_INTERVAL_SECONDS = 0.02

_CATEGORY_LIMITS = {
    "device": ("hours", DEVICE_INTERVAL_MIN_HOURS, DEVICE_INTERVAL_MAX_HOURS, DEVICE_INTERVAL_DEFAULT_HOURS),
    "link": ("minutes", LINK_INTERVAL_MIN_MINUTES, LINK_INTERVAL_MAX_MINUTES, LINK_INTERVAL_DEFAULT_MINUTES),
    "config": ("hours", CONFIG_INTERVAL_MIN_HOURS, CONFIG_INTERVAL_MAX_HOURS, CONFIG_INTERVAL_DEFAULT_HOURS),
}
_STRICT_DIGITS_RE = re.compile(r"^[0-9]+$")
_SAFE_PROJECT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_SAFE_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")


def _http_root():
    for env_name in ("HTTP_ROOT", "HTTP_ZTP_ROOT"):
        env_root = os.environ.get(env_name, "").strip()
        if env_root:
            return Path(env_root)
    candidate = Path(__file__).resolve().parent.parent
    if (candidate / "DAY0-Prepare").is_dir() or (candidate / "monitor").is_dir():
        return candidate
    for env_name in ("CONTEXT_DOCUMENT_ROOT", "DOCUMENT_ROOT"):
        doc_root = os.environ.get(env_name, "").strip()
        if doc_root:
            doc_candidate = Path(doc_root)
            if (doc_candidate / "DAY0-Prepare").is_dir() or (doc_candidate / "monitor").is_dir():
                return doc_candidate
    return candidate


_DEFAULT_HTTP_ROOT = _http_root()
STATUS_DIR = _DEFAULT_HTTP_ROOT / "monitor/status"
REQUEST_FILE = STATUS_DIR / "switch-collection.request"
STATUS_FILE = STATUS_DIR / "switch-collection.status.json"
PID_FILE = STATUS_DIR / "switch-collection.pid"
YAML_BACKUP_STATUS_FILE = STATUS_DIR / "yaml-backup.status.json"
CONTINUOUS_STATUS_FILE = STATUS_DIR / "continuous-collection.status.json"
CONTINUOUS_BACKUP_STATUS_FILE = STATUS_DIR / "continuous-backup.status.json"
AUTO_SCHEDULE_STATUS_FILE = STATUS_DIR / "auto-schedule.status.json"
AUTO_SCHEDULE_ACKS_FILE = STATUS_DIR / "auto-schedule.acks.json"
ACTIVE_IDENTITY_FILE = STATUS_DIR / "active-identity.json"
YAML_BACKUP_SOCKET = STATUS_DIR / ".yaml-backup.sock"

_DEFAULT_STATUS_DIR = STATUS_DIR
_DEFAULT_REQUEST_FILE = REQUEST_FILE
_DEFAULT_STATUS_FILE = STATUS_FILE
_DEFAULT_PID_FILE = PID_FILE
_DEFAULT_YAML_BACKUP_STATUS_FILE = YAML_BACKUP_STATUS_FILE
_DEFAULT_CONTINUOUS_STATUS_FILE = CONTINUOUS_STATUS_FILE
_DEFAULT_CONTINUOUS_BACKUP_STATUS_FILE = CONTINUOUS_BACKUP_STATUS_FILE
_DEFAULT_AUTO_SCHEDULE_STATUS_FILE = AUTO_SCHEDULE_STATUS_FILE
_DEFAULT_AUTO_SCHEDULE_ACKS_FILE = AUTO_SCHEDULE_ACKS_FILE
_DEFAULT_ACTIVE_IDENTITY_FILE = ACTIVE_IDENTITY_FILE
_DEFAULT_YAML_BACKUP_SOCKET = YAML_BACKUP_SOCKET

MAX_PASSWORD_BYTES = MAX_PASSWORD_UTF8_BYTES
PLATFORM_FORM_FIELD_NAMES = frozenset(f"{name}_password" for name in PLATFORM_PASSWORD_FIELDS)
CONTROL_AUTH_UNAVAILABLE_REASON = "control authentication module unavailable"
CONTROL_SCRIPT_NAMES = frozenset((
    "/monitor/control/switch-collection",
    "/cgi-bin/switch-collection-control",
))

NEW_AUTO_ACTIONS = frozenset((
    "auto_schedule_apply",
    "auto_schedule_stop",
    "auto_schedule_clear_passwords",
    "manual_collect",
    "manual_yaml_backup",
))
LEGACY_ACTIONS = frozenset((
    "collect",
    "yaml_backup",
    "continuous_collection_start",
    "continuous_collection_stop",
    "continuous_backup_start",
    "continuous_backup_stop",
))


def _runtime_path(current_value, default_value, relative):
    if current_value != default_value:
        return current_value
    if STATUS_DIR != _DEFAULT_STATUS_DIR and relative.startswith("monitor/status/"):
        return STATUS_DIR / relative.removeprefix("monitor/status/")
    return _http_root() / relative


def control_request_guard():
    """Require exact upstream authentication, role, and routing via control_auth."""
    root_str = str(_http_root())
    if root_str not in sys.path:
        sys.path.insert(0, root_str)
    try:
        from tools.control_auth import cgi_request_guard
    except Exception:
        return False, CONTROL_AUTH_UNAVAILABLE_REASON
    try:
        allowed, reason, _status = cgi_request_guard(
            os.environ,
            allowed_script_names=CONTROL_SCRIPT_NAMES,
            allow_head=False,
        )
    except Exception:
        return False, CONTROL_AUTH_UNAVAILABLE_REASON
    return allowed, reason


def post_control_guard():
    """Bind POST to the backend and exact service or literal tunnel origin."""
    server_addr = os.environ.get("SERVER_ADDR", "")
    try:
        address = ipaddress.IPv4Address(server_addr)
    except ipaddress.AddressValueError:
        return False, "invalid service address"
    canonical = str(address)
    if (
        server_addr != canonical
        or address.is_unspecified
        or address.is_multicast
        or int(address) == 0xFFFFFFFF
    ):
        return False, "invalid service address"
    expected_port = os.environ.get("CONTROL_SERVICE_PORT", "80")
    if (
        re.fullmatch(r"[1-9][0-9]{0,4}", expected_port) is None
        or int(expected_port) > 65535
        or os.environ.get("SERVER_PORT") != expected_port
    ):
        return False, "invalid service port"
    if os.environ.get("REQUEST_SCHEME") != "http":
        return False, "invalid request scheme"
    https_marker = os.environ.get("HTTPS")
    if https_marker not in {None, "off"}:
        condition = (
            "TLS is enabled" if https_marker.casefold() == "on"
            else "HTTPS indicator is invalid"
        )
        return False, f"{condition}; control POST requires plain HTTP on port {expected_port}"
    host = os.environ.get("HTTP_HOST", "")
    allowed_hosts = (
        {canonical, f"{canonical}:80"}
        if expected_port == "80" else {f"{canonical}:{expected_port}"}
    )
    origin = os.environ.get("HTTP_ORIGIN", "")
    fetch_site = os.environ.get("HTTP_SEC_FETCH_SITE", "").strip().casefold()
    allowed_origins = (
        {f"http://{canonical}", f"http://{canonical}:80"}
        if expected_port == "80"
        else {f"http://{canonical}:{expected_port}"}
    )
    if host not in allowed_hosts:
        # A plain SSH -L carries the browser's client authority unchanged.
        # Only literal 127.0.0.1 is supported; its local port is independent
        # of the already validated Apache port, and forwarded headers never
        # grant authority. Basic/route/XHR/Fetch-Site checks remain in force.
        local = re.fullmatch(r"127\.0\.0\.1(?::([1-9][0-9]{0,4}))?", host)
        if local is None or int(local.group(1) or "80") > 65535:
            return False, "invalid Host header"
        local_port = local.group(1) or "80"
        allowed_origins = ({"http://127.0.0.1", "http://127.0.0.1:80"}
                           if local_port == "80" else {f"http://127.0.0.1:{local_port}"})
    if origin not in allowed_origins:
        return False, "same-origin POST is required"
    if fetch_site and fetch_site != "same-origin":
        return False, "cross-site control request rejected"
    return True, ""


def process_state():
    pid_file = _runtime_path(
        PID_FILE, _DEFAULT_PID_FILE, "monitor/status/switch-collection.pid",
    )
    try:
        pid = int(pid_file.read_text(encoding="utf-8").strip())
        os.kill(pid, 0)
        return True, pid
    except PermissionError:
        return True, locals().get("pid")
    except (OSError, ValueError):
        return False, None


def collection_status():
    status_file = _runtime_path(
        STATUS_FILE, _DEFAULT_STATUS_FILE,
        "monitor/status/switch-collection.status.json",
    )
    try:
        value = json.loads(status_file.read_text(encoding="utf-8"))
        return status_with_remaining(value) if isinstance(value, dict) else {"state": "idle"}
    except (OSError, json.JSONDecodeError):
        return {"state": "idle"}


def yaml_backup_status():
    backup_file = _runtime_path(
        YAML_BACKUP_STATUS_FILE, _DEFAULT_YAML_BACKUP_STATUS_FILE,
        "monitor/status/yaml-backup.status.json",
    )
    try:
        value = json.loads(backup_file.read_text(encoding="utf-8"))
        if not isinstance(value, dict):
            return {"state": "idle"}
    except (OSError, json.JSONDecodeError):
        return {"state": "idle"}
    return status_with_remaining(value)


def status_with_remaining(value):
    """Derive a bounded live countdown from one worker-owned status payload."""
    value = dict(value)
    progress = value.pop("progress", None)
    if isinstance(progress,dict) and isinstance(progress.get("networks"),dict):
        fields = {"phase","planned","succeeded","failed_count","remaining","log_path","elapsed_seconds","updated_at"}
        value["progress"] = {
            "category": progress.get("category"),
            "trigger": progress.get("trigger"),
            "networks": {
                name: {k: v for k,v in row.items() if k in fields}
                for name,row in progress["networks"].items()
                if name in {"ethernet","infiniband","nvlink","eth","spx","ib","nvl"} and isinstance(row,dict)
            },
        }
    next_epoch = value.get("next_allowed_epoch")
    if isinstance(next_epoch, (int, float)) and not isinstance(next_epoch, bool):
        try:
            finite_epoch = float(next_epoch)
        except (OverflowError, TypeError, ValueError):
            finite_epoch = float("nan")
        if math.isfinite(finite_epoch):
            value["remaining_seconds"] = max(
                0, int(math.ceil(finite_epoch - time.time()))
            )
    return value


def _continuous_status(path):
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
        return value if isinstance(value, dict) else {
            "state": "stopped", "enabled": False,
        }
    except (OSError, json.JSONDecodeError):
        return {"state": "stopped", "enabled": False}


def continuous_collection_status():
    return _continuous_status(_runtime_path(
        CONTINUOUS_STATUS_FILE, _DEFAULT_CONTINUOUS_STATUS_FILE,
        "monitor/status/continuous-collection.status.json",
    ))


def continuous_backup_status():
    return _continuous_status(_runtime_path(
        CONTINUOUS_BACKUP_STATUS_FILE, _DEFAULT_CONTINUOUS_BACKUP_STATUS_FILE,
        "monitor/status/continuous-backup.status.json",
    ))


def continuous_status():
    """Compatibility alias for cached pages that still request `view=continuous`."""
    return continuous_collection_status()


def _read_regular_json_file(path):
    """Read a regular non-symlink JSON file safely; return `(exists, valid, doc)`."""
    target = Path(path)
    try:
        st = target.lstat()
    except FileNotFoundError:
        return False, True, None
    except OSError:
        return True, False, None
    if not stat.S_ISREG(st.st_mode) or st.st_size > 4 * 1024 * 1024:
        return True, False, None
    try:
        raw = target.read_text(encoding="utf-8", errors="strict")
        doc = json.loads(raw)
    except (OSError, UnicodeDecodeError, ValueError):
        return True, False, None
    return True, True, doc


def _read_active_pointer_project(root):
    """Inspect `DAY0-Prepare/activate-project` without importing `tools/`."""
    day0 = Path(root) / "DAY0-Prepare"
    pointer = day0 / "activate-project"
    if not os.path.lexists(pointer):
        return day0.is_dir(), True, None
    try:
        st = pointer.lstat()
        if not stat.S_ISLNK(st.st_mode):
            return True, False, None
        target_name = os.readlink(pointer)
    except OSError:
        return True, False, None
    if not _SAFE_PROJECT_RE.fullmatch(target_name):
        return True, False, None
    proj_dir = day0 / target_name
    try:
        pst = proj_dir.lstat()
    except OSError:
        return True, False, None
    if not stat.S_ISDIR(pst.st_mode):
        return True, False, None
    return True, True, target_name


def resolve_active_context():
    """Resolve `(ok, project, scope, activation_epoch)` comparing pointer & `active-identity.json`."""
    id_file = _runtime_path(
        ACTIVE_IDENTITY_FILE, _DEFAULT_ACTIVE_IDENTITY_FILE,
        "monitor/status/active-identity.json",
    )
    id_exists, id_valid, id_doc = _read_regular_json_file(id_file)
    if id_exists and (not id_valid or not isinstance(id_doc, dict) or id_doc.get("schema_version") != 1):
        return False, None, None, None

    root = _http_root()
    day0_exists, ptr_valid, ptr_project = _read_active_pointer_project(root)
    if not ptr_valid:
        return False, None, None, None

    if id_exists and isinstance(id_doc, dict):
        epoch = id_doc.get("activation_epoch")
        if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 1:
            return False, None, None, None
        id_state = str(id_doc.get("state") or ("unbound" if id_doc.get("project") is None else "active"))
        id_proj = id_doc.get("project")
        id_scope = id_doc.get("scope")
        if id_state != "active" or not isinstance(id_proj, str) or not _SAFE_PROJECT_RE.fullmatch(id_proj):
            return False, None, None, epoch
        if id_scope not in {"prod", "air", "all"}:
            return False, None, None, epoch
        if ptr_project is not None and ptr_project != id_proj:
            return False, None, None, epoch
        if day0_exists and ptr_project is None and os.path.lexists(root / "DAY0-Prepare" / id_proj):
            # DAY0-Prepare exists with project dirs, and activate-project was unlinked -> unbound!
            return False, None, None, epoch
        return True, id_proj, id_scope, epoch

    # Fallback when `active-identity.json` has not been created yet:
    sched_file = _runtime_path(
        AUTO_SCHEDULE_STATUS_FILE, _DEFAULT_AUTO_SCHEDULE_STATUS_FILE,
        "monitor/status/auto-schedule.status.json",
    )
    _s_exists, s_valid, sched_doc = _read_regular_json_file(sched_file)
    sched_scope = (
        sched_doc.get("scope")
        if (s_valid and isinstance(sched_doc, dict) and sched_doc.get("scope") in {"prod", "air", "all"})
        else None
    )
    if sched_scope is None:
        st_doc = collection_status()
        if isinstance(st_doc, dict) and st_doc.get("scope") in {"prod", "air", "all"}:
            sched_scope = st_doc["scope"]
        else:
            sched_scope = "prod"
    sched_epoch = (
        sched_doc.get("activation_epoch")
        if (
            s_valid and isinstance(sched_doc, dict)
            and isinstance(sched_doc.get("activation_epoch"), int)
            and not isinstance(sched_doc.get("activation_epoch"), bool)
            and sched_doc.get("activation_epoch") >= 1
        )
        else 1
    )

    if ptr_project is not None:
        return True, ptr_project, sched_scope, sched_epoch
    if day0_exists:
        return False, None, None, sched_epoch
    fallback_proj = (
        str(sched_doc["project"])
        if (s_valid and isinstance(sched_doc, dict) and isinstance(sched_doc.get("project"), str) and sched_doc["project"])
        else "default"
    )
    return True, fallback_proj, sched_scope, sched_epoch


def _default_auto_schedule_payload(project, scope, activation_epoch, *, process_alive):
    categories = {}
    for cat in AUTO_CATEGORIES:
        unit, lo, hi, default_val = _CATEGORY_LIMITS[cat]
        row = {
            "category": cat,
            "unit": unit,
            "min_interval": lo,
            "max_interval": hi,
            "saved_interval": default_val,
            "enabled": False,
            "status": "Paused",
            "in_flight_run_id": None,
            "last_actual_started_epoch": None,
            "next_due_epoch": None,
            "scheduled_at_epoch": None,
            "enqueue_seq": 0,
            "pending_merged": False,
            "actual_yield_count": 0,
            "starvation_promoted": False,
        }
        if cat == "link":
            row["ufm_slow"] = {
                "status": "idle",
                "pending": False,
                "pending_bound_link_seq": None,
                "attempt_seq": 0,
                "published_seq": 0,
                "bound_link_seq": 0,
            }
        elif cat == "config":
            row["credentials"] = {
                plat: {
                    "has_password": False,
                    "credential_version": 0,
                    "auth_halted": False,
                    "halt_reason": None,
                }
                for plat in PLATFORM_PASSWORD_FIELDS
            }
        categories[cat] = row
    return {
        "schema_version": 1,
        "project": project,
        "scope": scope,
        "activation_epoch": activation_epoch if activation_epoch is not None else 1,
        "schedule_version": 1,
        "migration_notices": [],
        "categories": categories,
        "manual": {
            "collect": {"state": "idle", "reused_categories": [], "queued_categories": []},
            "yaml_backup": {"state": "idle"},
        },
        "process_alive": bool(process_alive),
    }


def _sanitize_auto_schedule_payload(raw_doc, *, project, scope, activation_epoch, process_alive):
    base = _default_auto_schedule_payload(
        project if project is not None else raw_doc.get("project"),
        scope if scope is not None else (raw_doc.get("scope") or "prod"),
        activation_epoch if activation_epoch is not None else raw_doc.get("activation_epoch", 1),
        process_alive=process_alive,
    )
    if not isinstance(raw_doc, dict) or raw_doc.get("schema_version") != 1:
        return base
    if project is not None and raw_doc.get("project") not in {None, project}:
        return base
    if (
        activation_epoch is not None
        and isinstance(raw_doc.get("activation_epoch"), int)
        and raw_doc.get("activation_epoch") != activation_epoch
    ):
        return base

    sched_ver = raw_doc.get("schedule_version", 1)
    if not isinstance(sched_ver, bool) and isinstance(sched_ver, int) and sched_ver >= 0:
        base["schedule_version"] = sched_ver
    notices = raw_doc.get("migration_notices")
    if isinstance(notices, list):
        base["migration_notices"] = copy.deepcopy(notices)

    raw_cats = raw_doc.get("categories")
    if isinstance(raw_cats, dict):
        for cat in AUTO_CATEGORIES:
            rc = raw_cats.get(cat)
            if not isinstance(rc, dict):
                continue
            dst = base["categories"][cat]
            unit, lo, hi, default_val = _CATEGORY_LIMITS[cat]
            saved = rc.get("saved_interval", default_val)
            if not isinstance(saved, bool) and isinstance(saved, int) and lo <= saved <= hi:
                dst["saved_interval"] = saved
            enabled = rc.get("enabled") is True
            dst["enabled"] = enabled
            raw_status = rc.get("status")
            in_flight_id = rc.get("in_flight_run_id") if process_alive else None
            if not process_alive:
                dst["status"] = "Scheduled" if enabled else "Paused"
                dst["in_flight_run_id"] = None
            else:
                dst["status"] = raw_status if raw_status in AUTO_STATUS_VALUES else ("Scheduled" if enabled else "Paused")
                dst["in_flight_run_id"] = in_flight_id if isinstance(in_flight_id, str) and in_flight_id else None

            for epoch_key in ("last_actual_started_epoch", "next_due_epoch", "scheduled_at_epoch"):
                ev = rc.get(epoch_key)
                if not isinstance(ev, bool) and isinstance(ev, (int, float)) and math.isfinite(float(ev)):
                    dst[epoch_key] = float(ev)
                else:
                    dst[epoch_key] = None
            if rc.get("last_start_is_auto") is not True:
                dst["last_actual_started_epoch"] = None
            for int_key in ("enqueue_seq", "actual_yield_count"):
                iv = rc.get(int_key, 0)
                if not isinstance(iv, bool) and isinstance(iv, int) and iv >= 0:
                    dst[int_key] = iv
            dst["pending_merged"] = rc.get("pending_merged") is True
            dst["starvation_promoted"] = rc.get("starvation_promoted") is True
            if "missed_downtime_cycles_skipped" in rc:
                dst["missed_downtime_cycles_skipped"] = rc.get("missed_downtime_cycles_skipped") is True

            if cat == "link" and isinstance(rc.get("ufm_slow"), dict):
                ru = rc["ufm_slow"]
                dst["ufm_slow"] = {
                    "status": str(ru.get("status") or "idle") if process_alive else "idle",
                    "pending": bool(ru.get("pending")) if process_alive else False,
                    "pending_bound_link_seq": (
                        int(ru["pending_bound_link_seq"])
                        if (
                            process_alive
                            and not isinstance(ru.get("pending_bound_link_seq"), bool)
                            and isinstance(ru.get("pending_bound_link_seq"), int)
                        )
                        else None
                    ),
                    "attempt_seq": int(ru.get("attempt_seq", 0)) if isinstance(ru.get("attempt_seq"), int) and not isinstance(ru.get("attempt_seq"), bool) else 0,
                    "published_seq": int(ru.get("published_seq", 0)) if isinstance(ru.get("published_seq"), int) and not isinstance(ru.get("published_seq"), bool) else 0,
                    "bound_link_seq": int(ru.get("bound_link_seq", 0)) if isinstance(ru.get("bound_link_seq"), int) and not isinstance(ru.get("bound_link_seq"), bool) else 0,
                }
            elif cat == "config":
                raw_creds = rc.get("credentials")
                sanitized_creds = {}
                for plat in PLATFORM_PASSWORD_FIELDS:
                    pc = raw_creds.get(plat) if isinstance(raw_creds, dict) else None
                    cver = (
                        pc.get("credential_version", 0)
                        if isinstance(pc, dict)
                        else 0
                    )
                    if isinstance(cver, bool) or not isinstance(cver, int) or cver < 0:
                        cver = 0
                    has_pw = bool(process_alive and isinstance(pc, dict) and pc.get("has_password") is True)
                    halted = bool(process_alive and isinstance(pc, dict) and pc.get("auth_halted") is True)
                    hreason = (
                        str(pc["halt_reason"])
                        if (halted and isinstance(pc, dict) and isinstance(pc.get("halt_reason"), str) and pc["halt_reason"])
                        else None
                    )
                    sanitized_creds[plat] = {
                        "has_password": has_pw,
                        "credential_version": cver,
                        "auth_halted": halted,
                        "halt_reason": hreason,
                    }
                dst["credentials"] = sanitized_creds

    raw_manual = raw_doc.get("manual")
    if process_alive and isinstance(raw_manual, dict):
        mc = raw_manual.get("collect")
        if isinstance(mc, dict):
            base["manual"]["collect"] = {
                "state": str(mc.get("state") or "idle"),
                "reused_categories": [
                    str(c) for c in (mc.get("reused_categories") or [])
                    if str(c) in {"device", "link", "all"}
                ],
                "queued_categories": [
                    str(c) for c in (mc.get("queued_categories") or [])
                    if str(c) in {"device", "link", "all"}
                ],
            }
        mb = raw_manual.get("yaml_backup")
        if isinstance(mb, dict):
            base["manual"]["yaml_backup"] = {
                "state": str(mb.get("state") or "idle"),
            }
    return base


def auto_schedule_status(*, process_alive=None):
    if process_alive is None:
        process_alive, _pid = process_state()
    _ok, project, scope, activation_epoch = resolve_active_context()
    sched_file = _runtime_path(
        AUTO_SCHEDULE_STATUS_FILE, _DEFAULT_AUTO_SCHEDULE_STATUS_FILE,
        "monitor/status/auto-schedule.status.json",
    )
    exists, valid, raw_doc = _read_regular_json_file(sched_file)
    if exists and valid and isinstance(raw_doc, dict):
        return _sanitize_auto_schedule_payload(
            raw_doc,
            project=project,
            scope=scope,
            activation_epoch=activation_epoch,
            process_alive=process_alive,
        )
    return _default_auto_schedule_payload(
        project, scope or "prod", activation_epoch or 1, process_alive=process_alive,
    )


def validate_yaml_backup_password(value):
    if not isinstance(value, str):
        raise ValueError("password must be text")
    encoded = value.encode("utf-8", errors="strict")
    if len(encoded) > MAX_PASSWORD_UTF8_BYTES:
        raise ValueError(f"password exceeds {MAX_PASSWORD_UTF8_BYTES} bytes")
    if any(marker in value for marker in ("\x00", "\r", "\n")):
        raise ValueError("password contains a forbidden control character")
    return value


def validate_password_batch_inputs(raw_passwords):
    """Atomically validate `eth/ib/nvl` password mapping (`<= 256 B` UTF-8, no control chars)."""
    normalized = {plat: None for plat in PLATFORM_PASSWORD_FIELDS}
    if raw_passwords is None:
        return normalized
    if not isinstance(raw_passwords, dict):
        raise ValueError("passwords must be an object")
    for raw_key, raw_val in raw_passwords.items():
        if not isinstance(raw_key, str):
            raise ValueError("password platform key must be text")
        slot = raw_key.strip().casefold().removesuffix("_password")
        if slot not in PLATFORM_PASSWORD_FIELDS:
            raise ValueError(f"unsupported password slot: {raw_key!r}")
        if raw_val is None or raw_val == "":
            normalized[slot] = None
            continue
        if not isinstance(raw_val, str):
            raise ValueError(f"{slot}_password must be text")
        if any(ch in raw_val for ch in ("\x00", "\r", "\n")):
            raise ValueError(f"{slot}_password contains a forbidden control character")
        encoded = raw_val.encode("utf-8", errors="strict")
        if len(encoded) > MAX_PASSWORD_UTF8_BYTES:
            raise ValueError(
                f"{slot}_password UTF-8 length {len(encoded)} exceeds {MAX_PASSWORD_UTF8_BYTES} bytes"
            )
        normalized[slot] = raw_val
    return normalized


def validate_auto_category_interval(category, raw_value):
    cat = str(category or "").strip().casefold()
    if cat not in _CATEGORY_LIMITS:
        raise ValueError(f"unknown category: {category!r}")
    _unit, lo, hi, _default = _CATEGORY_LIMITS[cat]
    if raw_value is None or isinstance(raw_value, (bool, float)):
        raise ValueError(f"{cat} interval must be a positive integer between {lo} and {hi}")
    if isinstance(raw_value, int):
        val = raw_value
    elif isinstance(raw_value, str):
        stripped = raw_value.strip()
        if not stripped.isascii() or not _STRICT_DIGITS_RE.fullmatch(stripped):
            raise ValueError(f"{cat} interval must be a positive integer between {lo} and {hi}")
        val = int(stripped, 10)
    else:
        raise ValueError(f"{cat} interval must be a positive integer between {lo} and {hi}")
    if not (lo <= val <= hi):
        raise ValueError(f"{cat} interval {val} out of range [{lo}, {hi}]")
    return val


def validate_continuous_interval(value, action):
    if not isinstance(value, str) or not value.isascii() or not value.isdigit():
        raise ValueError("interval_minutes must be a decimal integer")
    interval = int(value)
    if action == "continuous_collection_start":
        minimum = MIN_CONTINUOUS_INTERVAL_MINUTES
        maximum = MAX_CONTINUOUS_INTERVAL_MINUTES
    elif action == "continuous_backup_start":
        minimum = MIN_CONTINUOUS_BACKUP_INTERVAL_MINUTES
        maximum = MAX_CONTINUOUS_BACKUP_INTERVAL_MINUTES
    else:
        raise ValueError("unsupported continuous interval action")
    if not minimum <= interval <= maximum:
        raise ValueError(
            "interval_minutes must be between "
            f"{minimum} and {maximum}"
        )
    return interval


def is_cooling_down(value):
    """Accept only a finite positive numeric countdown from worker status."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    try:
        return math.isfinite(float(value)) and float(value) > 0
    except (OverflowError, TypeError, ValueError):
        return False


def send_memory_request(message):
    socket_path = _runtime_path(
        YAML_BACKUP_SOCKET, _DEFAULT_YAML_BACKUP_SOCKET,
        "monitor/status/.yaml-backup.sock",
    )
    payload = json.dumps(
        message, ensure_ascii=False, separators=(",", ":"),
    ).encode("utf-8")
    if len(payload) > MAX_MEMORY_IPC_BYTES:
        raise ValueError(f"IPC message length {len(payload)} exceeds {MAX_MEMORY_IPC_BYTES} bytes")
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as endpoint:
        sent = endpoint.sendto(payload, str(socket_path))
    if sent != len(payload):
        raise OSError(errno.EIO, "incomplete YAML backup request")


def _ack_quad_key(project, scope, activation_epoch, request_id):
    return f"{project}\x1f{scope}\x1f{int(activation_epoch)}\x1f{request_id}"


def _compute_non_secret_params_sha256(
    *,
    action,
    selected_categories=(),
    intervals=None,
    platforms=(),
    expected_project=None,
    expected_scope=None,
    expected_activation_epoch=None,
    expected_schedule_version=None,
    password_slots_present=(),
):
    canonical_doc = {
        "action": action,
        "selected_categories": list(selected_categories),
        "intervals": {k: int(v) for k, v in sorted((intervals or {}).items())},
        "platforms": list(platforms),
        "expected_project": expected_project,
        "expected_scope": expected_scope,
        "expected_activation_epoch": expected_activation_epoch,
        "expected_schedule_version": expected_schedule_version,
        "password_slots_present": sorted(password_slots_present),
    }
    encoded = json.dumps(canonical_doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _read_ack_store():
    acks_file = _runtime_path(
        AUTO_SCHEDULE_ACKS_FILE, _DEFAULT_AUTO_SCHEDULE_ACKS_FILE,
        "monitor/status/auto-schedule.acks.json",
    )
    exists, valid, doc = _read_regular_json_file(acks_file)
    if not exists or not valid or not isinstance(doc, dict) or doc.get("schema_version") != 1:
        return {}, {}
    acks = doc.get("acks")
    attempts = doc.get("attempt_outcomes")
    return (
        acks if isinstance(acks, dict) else {},
        attempts if isinstance(attempts, dict) else {},
    )


def wait_for_worker_ack(
    *,
    project,
    scope,
    activation_epoch,
    request_id,
    params_sha256,
    attempt_nonce,
    timeout_seconds=None,
):
    """Bound-wait (`<= 1.5s`) on the 4-tuple `(project, scope, activation_epoch, request_id)` receipt."""
    if timeout_seconds is None:
        timeout_seconds = ACK_WAIT_TIMEOUT_SECONDS
    quad = _ack_quad_key(project, scope, activation_epoch, request_id)
    bound_timeout = min(max(float(timeout_seconds), 0.0), 1.5)
    deadline = time.monotonic() + bound_timeout

    while True:
        acks, attempts = _read_ack_store()
        if attempt_nonce and attempt_nonce in attempts:
            outcome = attempts[attempt_nonce]
            if isinstance(outcome, dict) and isinstance(outcome.get("payload"), dict):
                http_status = str(outcome.get("http_status") or "200 OK")
                payload = dict(outcome["payload"])
                payload.setdefault("process_alive", True)
                return payload, http_status

        entry = acks.get(quad)
        if isinstance(entry, dict):
            if (
                entry.get("project") == project
                and entry.get("scope") == scope
                and entry.get("activation_epoch") == activation_epoch
                and entry.get("request_id") == request_id
            ):
                if entry.get("params_sha256") != params_sha256:
                    return (
                        {
                            "error": "request_id_conflict",
                            "message": "request_id already used with different action or parameters",
                            "confirmed": False,
                            "request_id": request_id,
                            "process_alive": True,
                        },
                        "400 Bad Request",
                    )
                result_fields = entry.get("result") if isinstance(entry.get("result"), dict) else {}
                http_status = str(entry.get("http_status") or "200 OK")
                payload = {
                    **result_fields,
                    "confirmed": bool(entry.get("confirmed", True)),
                    "project": project,
                    "scope": scope,
                    "activation_epoch": activation_epoch,
                    "request_id": request_id,
                    "schedule_version": entry.get("schedule_version", result_fields.get("schedule_version")),
                    "process_alive": True,
                }
                return payload, http_status

        now = time.monotonic()
        if now >= deadline:
            break
        time.sleep(min(ACK_POLL_INTERVAL_SECONDS, max(0.0, deadline - now)))

    return (
        {
            "confirmed": False,
            "pending_verification": True,
            "project": project,
            "scope": scope,
            "activation_epoch": activation_epoch,
            "request_id": request_id,
            "process_alive": True,
        },
        "202 Accepted",
    )


def _extract_backup_passwords(fields):
    passwords = fields.get("password", [])
    has_platform_field = any(name in fields for name in PLATFORM_FORM_FIELD_NAMES)
    if len(passwords) > 1 or (len(passwords) == 0 and not has_platform_field):
        return None, None, "exactly one password field is required"
    raw_base = passwords[0] if len(passwords) == 1 else ""
    base_password = validate_yaml_backup_password(raw_base)
    overrides = {}
    for plat in PLATFORM_PASSWORD_FIELDS:
        form_key = f"{plat}_password"
        if form_key not in fields:
            continue
        values = fields[form_key]
        if len(values) != 1:
            return None, None, f"at most one {form_key} field is allowed"
        validated = validate_yaml_backup_password(values[0])
        if validated:
            overrides[plat] = validated
    if overrides or (len(passwords) == 0 and has_platform_field):
        platform_passwords = {
            plat: overrides.get(plat, "" if plat == "spx" else base_password)
            for plat in PLATFORM_PASSWORD_FIELDS
        }
    else:
        platform_passwords = None
    return base_password, platform_passwords, ""


def send_yaml_backup_request(password, passwords=None):
    message = {
        "action": "yaml_backup",
        "password": validate_yaml_backup_password(password),
    }
    if passwords:
        message["passwords"] = {
            plat: validate_yaml_backup_password(passwords.get(plat, ""))
            for plat in PLATFORM_PASSWORD_FIELDS
        }
    send_memory_request(message)


def request_action():
    request_file = _runtime_path(
        REQUEST_FILE, _DEFAULT_REQUEST_FILE,
        "monitor/status/switch-collection.request",
    )
    try:
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(request_file, flags)
        with os.fdopen(descriptor, "r", encoding="utf-8") as stream:
            fcntl.flock(stream.fileno(), fcntl.LOCK_SH)
            metadata = os.fstat(stream.fileno())
            if (
                not stat.S_ISREG(metadata.st_mode)
                or metadata.st_nlink != 1
                or metadata.st_size > 64
            ):
                return ""
            value = stream.read(64).strip()
            return value if value == "collect" else ""
    except OSError:
        return ""


def write_request(action):
    if action != "collect":
        raise ValueError("only a non-interrupting collection request is supported")
    request_file = _runtime_path(
        REQUEST_FILE, _DEFAULT_REQUEST_FILE,
        "monitor/status/switch-collection.request",
    )
    flags = (
        os.O_RDWR | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    descriptor = os.open(request_file, flags)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
            raise OSError(errno.EINVAL, "request target is not a regular file")
        os.lseek(descriptor, 0, os.SEEK_SET)
        os.ftruncate(descriptor, 0)
        os.write(descriptor, (action + "\n").encode("ascii"))
        os.fsync(descriptor)
    finally:
        fcntl.flock(descriptor, fcntl.LOCK_UN)
        os.close(descriptor)


def _read_post_body_bytes(content_length):
    stream = sys.stdin
    buf = getattr(stream, "buffer", None)
    if buf is not None:
        raw = buf.read(content_length + 1)
        if isinstance(raw, str):
            raw = raw.encode("utf-8", errors="strict")
    else:
        text = stream.read(content_length + 1)
        raw = text.encode("utf-8", errors="strict")
    return raw


def _parse_nonneg_int_field(raw_value, field_name, *, min_value=0):
    if raw_value is None:
        return None
    if isinstance(raw_value, (bool, float)):
        raise ValueError(f"{field_name} must be an integer >= {min_value}")
    if isinstance(raw_value, int):
        val = raw_value
    elif isinstance(raw_value, str):
        stripped = raw_value.strip()
        if not stripped:
            return None
        if not stripped.isascii() or not _STRICT_DIGITS_RE.fullmatch(stripped):
            raise ValueError(f"{field_name} must be an integer >= {min_value}")
        val = int(stripped, 10)
    else:
        raise ValueError(f"{field_name} must be an integer >= {min_value}")
    if val < min_value:
        raise ValueError(f"{field_name} must be >= {min_value}")
    return val


def _extract_single_form_scalar(fields, name):
    if name not in fields:
        return None
    vals = fields[name]
    if len(vals) != 1:
        raise ValueError(f"at most one {name} field is allowed")
    return vals[0]


def _normalize_new_action_request(json_doc, form_fields):
    """Parse & atomically validate one v3.1.25 `Auto` or `manual_*` POST request."""
    is_json = json_doc is not None
    if is_json:
        action = json_doc.get("action")
        raw_req_id = json_doc.get("request_id") if "request_id" in json_doc else None
        has_req_id = "request_id" in json_doc and json_doc.get("request_id") is not None
        exp_proj = json_doc.get("expected_project")
        exp_scope = json_doc.get("expected_scope")
        exp_epoch_raw = json_doc.get("expected_activation_epoch")
        exp_ver_raw = json_doc.get("expected_schedule_version")
    else:
        action = _extract_single_form_scalar(form_fields, "action")
        has_req_id = "request_id" in form_fields
        raw_req_id = _extract_single_form_scalar(form_fields, "request_id")
        exp_proj = _extract_single_form_scalar(form_fields, "expected_project")
        exp_scope = _extract_single_form_scalar(form_fields, "expected_scope")
        exp_epoch_raw = _extract_single_form_scalar(form_fields, "expected_activation_epoch")
        exp_ver_raw = _extract_single_form_scalar(form_fields, "expected_schedule_version")
        if exp_proj == "":
            exp_proj = None
        if exp_scope == "":
            exp_scope = None

    if has_req_id:
        if not isinstance(raw_req_id, str) or not _SAFE_REQUEST_ID_RE.fullmatch(raw_req_id):
            raise ValueError("invalid request_id")
        request_id = raw_req_id
    else:
        request_id = uuid.uuid4().hex

    if exp_proj is not None and (not isinstance(exp_proj, str) or not exp_proj.strip()):
        raise ValueError("expected_project must be a non-empty string")
    if exp_scope is not None and (not isinstance(exp_scope, str) or not exp_scope.strip()):
        raise ValueError("expected_scope must be a non-empty string")
    exp_epoch = _parse_nonneg_int_field(exp_epoch_raw, "expected_activation_epoch", min_value=1)
    exp_ver = _parse_nonneg_int_field(exp_ver_raw, "expected_schedule_version", min_value=0)

    # Reject any unknown `*_password` keys in JSON or form before extracting password slots!
    raw_pw_map = {}
    if is_json:
        for k, v in json_doc.items():
            if k == "passwords":
                if v is not None:
                    if not isinstance(v, dict):
                        raise ValueError("passwords must be an object")
                    for pk, pv in v.items():
                        raw_pw_map[pk] = pv
            elif k.endswith("_password"):
                raw_pw_map[k] = v
            elif k == "password" and action == "manual_yaml_backup" and v not in (None, ""):
                validated_shared = validate_yaml_backup_password(v)
                for plat in PLATFORM_PASSWORD_FIELDS:
                    raw_pw_map.setdefault(plat, validated_shared)
    else:
        for k, vals in form_fields.items():
            if k.endswith("_password"):
                if len(vals) != 1:
                    raise ValueError(f"at most one {k} field is allowed")
                raw_pw_map[k] = vals[0]
            elif k == "password" and action == "manual_yaml_backup":
                if len(vals) != 1:
                    raise ValueError("at most one password field is allowed")
                if vals[0]:
                    validated_shared = validate_yaml_backup_password(vals[0])
                    for plat in PLATFORM_PASSWORD_FIELDS:
                        raw_pw_map.setdefault(plat, validated_shared)

    if action not in {"auto_schedule_apply", "manual_yaml_backup"} and raw_pw_map:
        raise ValueError(f"{action} does not accept password fields")

    validated_passwords = validate_password_batch_inputs(raw_pw_map) if raw_pw_map else {
        plat: None for plat in PLATFORM_PASSWORD_FIELDS
    }

    selected_categories = []
    intervals = {}
    platforms = []

    if action in {"auto_schedule_apply", "auto_schedule_stop"}:
        if is_json:
            raw_sel = json_doc.get("selected_categories")
            if not isinstance(raw_sel, list):
                raise ValueError("selected_categories must be a list")
            raw_cat_items = raw_sel
        else:
            raw_cat_items = []
            for item in form_fields.get("selected_categories", []):
                for part in item.split(","):
                    if part.strip():
                        raw_cat_items.append(part.strip())
        for raw_cat in raw_cat_items:
            if not isinstance(raw_cat, str):
                raise ValueError("category name must be text")
            cat = raw_cat.strip().casefold()
            if cat not in _CATEGORY_LIMITS:
                raise ValueError(f"unknown category: {raw_cat!r}")
            if cat not in selected_categories:
                selected_categories.append(cat)
        if not selected_categories:
            raise ValueError(f"at least one category must be selected for {action}")

    if action == "auto_schedule_apply":
        raw_intervals = {}
        if is_json:
            if "intervals" in json_doc and json_doc["intervals"] is not None:
                if not isinstance(json_doc["intervals"], dict):
                    raise ValueError("intervals must be an object")
                raw_intervals.update(json_doc["intervals"])
            for cat in AUTO_CATEGORIES:
                alt_key = f"{cat}_interval"
                if alt_key in json_doc and cat not in raw_intervals:
                    raw_intervals[cat] = json_doc[alt_key]
        else:
            for cat in AUTO_CATEGORIES:
                alt_key = f"{cat}_interval"
                if alt_key in form_fields:
                    raw_intervals[cat] = _extract_single_form_scalar(form_fields, alt_key)
        for cat in selected_categories:
            if cat not in raw_intervals:
                raise ValueError(f"missing interval for selected category {cat!r}")
            intervals[cat] = validate_auto_category_interval(cat, raw_intervals[cat])

    if action == "auto_schedule_clear_passwords":
        if is_json and "platforms" in json_doc and json_doc["platforms"] is not None:
            raw_plats = json_doc["platforms"]
            if not isinstance(raw_plats, list) or not raw_plats:
                raise ValueError("platforms must be a non-empty list")
            for rp in raw_plats:
                if not isinstance(rp, str):
                    raise ValueError("platform must be text")
                p = rp.strip().casefold()
                if p not in PLATFORM_PASSWORD_FIELDS:
                    raise ValueError(f"unknown platform {rp!r}")
                if p not in platforms:
                    platforms.append(p)
        elif not is_json and "platforms" in form_fields:
            for item in form_fields["platforms"]:
                for part in item.split(","):
                    if part.strip():
                        p = part.strip().casefold()
                        if p not in PLATFORM_PASSWORD_FIELDS:
                            raise ValueError(f"unknown platform {part!r}")
                        if p not in platforms:
                            platforms.append(p)
            if not platforms:
                raise ValueError("platforms cannot be empty")
        else:
            platforms = list(PLATFORM_PASSWORD_FIELDS)

    return {
        "action": action,
        "request_id": request_id,
        "expected_project": exp_proj,
        "expected_scope": exp_scope,
        "expected_activation_epoch": exp_epoch,
        "expected_schedule_version": exp_ver,
        "selected_categories": selected_categories,
        "intervals": intervals,
        "platforms": platforms,
        "passwords": validated_passwords,
    }


def respond(payload, status="200 OK"):
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    print(f"Status: {status}\r")
    print("Content-Type: application/json; charset=utf-8\r")
    print("Cache-Control: no-store\r")
    print("Content-Length: {0}\r".format(len(body)))
    print("\r")
    sys.stdout.flush()
    sys.stdout.buffer.write(body)


def _reject_auto_conflict(action, schedule):
    """The standalone CGI rejects stale manual submissions before dispatch."""
    if action in {"collect", "manual_collect"}:
        names = ("device", "link")
    elif action in {"yaml_backup", "manual_yaml_backup"}:
        names = ("config",)
    else:
        return False
    cats = schedule["categories"]
    blocked = [k for k in names if cats[k].get("enabled") or cats[k].get("in_flight_run_id")
               or cats[k].get("status") in {"Scheduled", "Running"}]
    if not blocked:
        return False
    respond({
        "error": "Pause Auto " + ", ".join(blocked) + " and wait for completion",
        "state": "blocked", "confirmed": False, "process_alive": True,
        "blocking_categories": blocked, "reused_categories": [], "queued_categories": [],
    }, "409 Conflict")
    return True


def main():
    allowed, reason = control_request_guard()
    if not allowed:
        if reason == CONTROL_AUTH_UNAVAILABLE_REASON:
            status = "503 Service Unavailable"
        elif reason == "method not allowed":
            status = "405 Method Not Allowed"
        else:
            status = "403 Forbidden"
        respond({"error": reason or "forbidden"}, status)
        return
    method = os.environ.get("REQUEST_METHOD", "GET").upper()
    if method == "POST":
        if os.environ.get("HTTP_X_REQUESTED_WITH") != "SwitchCollectionControl":
            respond({"error": "missing control request header"}, "403 Forbidden")
            return
        allowed, reason = post_control_guard()
        if not allowed:
            respond({"error": reason}, "403 Forbidden")
            return
    elif method != "GET":
        respond({"error": "method not allowed"}, "405 Method Not Allowed")
        return

    alive, _pid = process_state()
    if method == "GET":
        query = parse_qs(os.environ.get("QUERY_STRING", ""), keep_blank_values=True)
        view_values = query.get("view", [""])
        if len(view_values) != 1 or view_values[0] not in {
            "", "switch", "yaml_backup", "continuous",
            "continuous_collection", "continuous_backup", "auto_schedule",
        }:
            respond({"error": "invalid status view"}, "400 Bad Request")
            return
        view = view_values[0]
        if view == "auto_schedule":
            respond(auto_schedule_status(process_alive=alive))
            return
        status = collection_status()
        backup_status = yaml_backup_status()
        recurring_collection_status = continuous_collection_status()
        recurring_backup_status = continuous_backup_status()
        pending = request_action()
        if alive and pending == "collect" and status.get("state") != "collecting":
            status = {**status, "state": "queued"}
        selected = {
            "yaml_backup": backup_status,
            "continuous": recurring_collection_status,
            "continuous_collection": recurring_collection_status,
            "continuous_backup": recurring_backup_status,
        }.get(view, status)
        respond({**selected, "process_alive": alive})
        return

    try:
        length = int(os.environ.get("CONTENT_LENGTH", "0"))
    except ValueError:
        length = -1
    if length < 0:
        respond({"error": "invalid request length", "confirmed": False}, "400 Bad Request")
        return
    if length > MAX_CONTROL_POST_BODY_BYTES:
        respond(
            {
                "error": "payload_too_large",
                "message": f"POST body length {length} exceeds {MAX_CONTROL_POST_BODY_BYTES} bytes",
                "confirmed": False,
            },
            "413 Payload Too Large",
        )
        return
    try:
        raw_body = _read_post_body_bytes(length)
    except UnicodeError:
        respond({"error": "request body must be valid UTF-8", "confirmed": False}, "400 Bad Request")
        return
    if len(raw_body) > MAX_CONTROL_POST_BODY_BYTES:
        respond(
            {
                "error": "payload_too_large",
                "message": f"POST body length {len(raw_body)} exceeds {MAX_CONTROL_POST_BODY_BYTES} bytes",
                "confirmed": False,
            },
            "413 Payload Too Large",
        )
        return
    try:
        body_text = raw_body.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        respond({"error": "request body must be valid UTF-8", "confirmed": False}, "400 Bad Request")
        return

    content_type = os.environ.get("CONTENT_TYPE", "").split(";", 1)[0].strip().casefold()
    is_json_payload = content_type == "application/json" or body_text.lstrip().startswith("{")
    json_doc = None
    fields = {}
    if is_json_payload:
        try:
            json_doc = json.loads(body_text)
        except json.JSONDecodeError:
            respond({"error": "invalid JSON request body", "confirmed": False}, "400 Bad Request")
            return
        if not isinstance(json_doc, dict):
            respond({"error": "JSON request body must be an object", "confirmed": False}, "400 Bad Request")
            return
        action = json_doc.get("action") if isinstance(json_doc.get("action"), str) else None
    else:
        fields = parse_qs(body_text, keep_blank_values=True)
        actions = fields.get("action", [])
        if len(actions) != 1 or actions[0] not in {
            "collect", "yaml_backup",
            "continuous_collection_start", "continuous_collection_stop",
            "continuous_backup_start", "continuous_backup_stop",
            *NEW_AUTO_ACTIONS,
        }:
            respond({"error": "unsupported collection action", "confirmed": False}, "400 Bad Request")
            return
        action = actions[0]

    if action not in (NEW_AUTO_ACTIONS | LEGACY_ACTIONS):
        respond({"error": "unsupported collection action", "confirmed": False}, "400 Bad Request")
        return

    # ── New v3.1.25 Auto Scheduler & Manual Actions ──────────────────────────
    if action in NEW_AUTO_ACTIONS:
        try:
            normalized_req = _normalize_new_action_request(json_doc, fields)
        except ValueError as exc:
            respond({"error": str(exc), "confirmed": False}, "400 Bad Request")
            return

        if not alive:
            respond(
                {
                    "error": "switch collection worker is not running",
                    "state": "stopped",
                    "confirmed": False,
                    "process_alive": False,
                },
                "409 Conflict",
            )
            return

        ctx_ok, cur_project, cur_scope, cur_epoch = resolve_active_context()
        if (
            not ctx_ok
            or cur_project is None
            or cur_scope is None
            or cur_epoch is None
            or (
                normalized_req["expected_project"] is not None
                and normalized_req["expected_project"] != cur_project
            )
            or (
                normalized_req["expected_scope"] is not None
                and normalized_req["expected_scope"] != cur_scope
            )
            or (
                normalized_req["expected_activation_epoch"] is not None
                and normalized_req["expected_activation_epoch"] != cur_epoch
            )
        ):
            respond(
                {
                    "error": "active_project_changed",
                    "confirmed": False,
                    "project": cur_project,
                    "scope": cur_scope,
                    "activation_epoch": cur_epoch,
                    "process_alive": True,
                },
                "409 Conflict",
            )
            return

        cur_sched = auto_schedule_status(process_alive=True)
        cur_sched_ver = int(cur_sched.get("schedule_version", 1))
        if (
            normalized_req["expected_schedule_version"] is not None
            and normalized_req["expected_schedule_version"] != cur_sched_ver
        ):
            respond(
                {
                    "error": "schedule_version_conflict",
                    "confirmed": False,
                    "schedule_version": cur_sched_ver,
                    "project": cur_project,
                    "scope": cur_scope,
                    "activation_epoch": cur_epoch,
                    "process_alive": True,
                },
                "409 Conflict",
            )
            return

        if _reject_auto_conflict(action, cur_sched):
            return

        pw_slots_present = [
            plat for plat in PLATFORM_PASSWORD_FIELDS
            if normalized_req["passwords"].get(plat)
        ]
        params_sha256 = _compute_non_secret_params_sha256(
            action=action,
            selected_categories=normalized_req["selected_categories"],
            intervals=normalized_req["intervals"],
            platforms=normalized_req["platforms"],
            expected_project=cur_project,
            expected_scope=cur_scope,
            expected_activation_epoch=cur_epoch,
            expected_schedule_version=normalized_req["expected_schedule_version"],
            password_slots_present=pw_slots_present,
        )

        # Pre-check existing 4-tuple ack receipt for conflicting parameter reuse on same `request_id`:
        existing_acks, _attempts = _read_ack_store()
        quad_key = _ack_quad_key(
            cur_project, cur_scope, cur_epoch, normalized_req["request_id"],
        )
        existing_entry = existing_acks.get(quad_key)
        if (
            isinstance(existing_entry, dict)
            and existing_entry.get("params_sha256") is not None
            and existing_entry.get("params_sha256") != params_sha256
        ):
            respond(
                {
                    "error": "request_id_conflict",
                    "message": "request_id already used with different action or parameters",
                    "confirmed": False,
                    "request_id": normalized_req["request_id"],
                    "process_alive": True,
                },
                "400 Bad Request",
            )
            return

        attempt_nonce = secrets.token_hex(16)
        ipc_message = {
            "action": action,
            "request_id": normalized_req["request_id"],
            "attempt_nonce": attempt_nonce,
            "params_sha256": params_sha256,
            "expected_project": cur_project,
            "expected_scope": cur_scope,
            "expected_activation_epoch": cur_epoch,
            "expected_schedule_version": normalized_req["expected_schedule_version"],
        }
        if normalized_req["selected_categories"]:
            ipc_message["selected_categories"] = normalized_req["selected_categories"]
        if normalized_req["intervals"]:
            ipc_message["intervals"] = normalized_req["intervals"]
        if normalized_req["platforms"]:
            ipc_message["platforms"] = normalized_req["platforms"]
        if any(normalized_req["passwords"].values()):
            ipc_message["passwords"] = {
                plat: normalized_req["passwords"][plat]
                for plat in PLATFORM_PASSWORD_FIELDS
                if normalized_req["passwords"][plat]
            }

        try:
            send_memory_request(ipc_message)
        except ValueError as exc:
            respond({"error": str(exc), "confirmed": False}, "400 Bad Request")
            return
        except OSError as exc:
            respond(
                {"error": f"{action} request failed: {exc}", "confirmed": False},
                "503 Service Unavailable",
            )
            return
        finally:
            if "passwords" in ipc_message and isinstance(ipc_message["passwords"], dict):
                ipc_message["passwords"].clear()

        ack_payload, ack_http_status = wait_for_worker_ack(
            project=cur_project,
            scope=cur_scope,
            activation_epoch=cur_epoch,
            request_id=normalized_req["request_id"],
            params_sha256=params_sha256,
            attempt_nonce=attempt_nonce,
        )
        respond(ack_payload, ack_http_status)
        return

    # ── Legacy Backward-Compatible POST Actions ──────────────────────────────
    if is_json_payload:
        respond({"error": "unsupported collection action"}, "400 Bad Request")
        return
    if not alive:
        respond({"error": "switch collection worker is not running",
                 "state": "stopped", "process_alive": False}, "409 Conflict")
        return

    status = collection_status()
    backup_status = yaml_backup_status()
    recurring_collection_status = continuous_collection_status()
    recurring_backup_status = continuous_backup_status()
    pending = request_action()
    if alive and pending == "collect" and status.get("state") != "collecting":
        status = {**status, "state": "queued"}

    switch_busy = status.get("state") in {"queued", "collecting", "stopping"}
    backup_busy = backup_status.get("state") in {"queued", "collecting"}
    switch_cooling = is_cooling_down(status.get("remaining_seconds"))
    backup_cooling = is_cooling_down(backup_status.get("remaining_seconds"))
    continuous_collection_enabled = (
        recurring_collection_status.get("enabled") is True
    )
    continuous_backup_enabled = recurring_backup_status.get("enabled") is True

    if action == "continuous_collection_start":
        intervals = fields.get("interval_minutes", [])
        if len(intervals) != 1 or set(fields) != {"action", "interval_minutes"}:
            respond({"error": "exactly one interval_minutes field is required"},
                    "400 Bad Request")
            return
        if continuous_collection_enabled:
            respond({"error": "continuous collection is already enabled"},
                    "409 Conflict")
            return
        if switch_busy:
            respond({"error": "manual collection is already running"},
                    "409 Conflict")
            return
        try:
            message = {
                "action": "continuous_collection_start",
                "interval_minutes": validate_continuous_interval(
                    intervals[0], action,
                ),
            }
            send_memory_request(message)
        except ValueError as exc:
            respond({"error": str(exc)}, "400 Bad Request")
            return
        except OSError as exc:
            respond({"error": f"continuous collection request failed: {exc}"},
                    "503 Service Unavailable")
            return
        respond({"state": "scheduled", "enabled": True,
                 "interval_minutes": message["interval_minutes"],
                 "message": "accepted; worker will wait for collection work and cooldown",
                 "process_alive": True})
        return

    if action == "continuous_backup_start":
        intervals = fields.get("interval_minutes", [])
        allowed_fields = {"action", "password", "interval_minutes"} | PLATFORM_FORM_FIELD_NAMES
        has_pw = len(fields.get("password", [])) == 1 or (
            "password" not in fields and any(name in fields for name in PLATFORM_FORM_FIELD_NAMES)
        )
        if (
            not has_pw
            or len(intervals) != 1
            or "action" not in fields
            or "interval_minutes" not in fields
            or not set(fields).issubset(allowed_fields)
        ):
            respond({"error": "password and interval_minutes are required"},
                    "400 Bad Request")
            return
        if continuous_backup_enabled:
            respond({"error": "continuous backup is already enabled"},
                    "409 Conflict")
            return
        if backup_busy:
            respond({"error": "manual backup is already running"},
                    "409 Conflict")
            return
        try:
            base_pw, platform_pws, pw_err = _extract_backup_passwords(fields)
            if pw_err:
                raise ValueError(pw_err)
            message = {
                "action": "continuous_backup_start",
                "password": base_pw,
                "interval_minutes": validate_continuous_interval(
                    intervals[0], action,
                ),
            }
            if platform_pws:
                message["passwords"] = platform_pws
            send_memory_request(message)
        except ValueError as exc:
            respond({"error": str(exc)}, "400 Bad Request")
            return
        except OSError as exc:
            respond({"error": f"continuous backup request failed: {exc}"},
                    "503 Service Unavailable")
            return
        respond({"state": "scheduled", "enabled": True,
                 "interval_minutes": message["interval_minutes"],
                 "message": "accepted; worker will wait for backup work and cooldown",
                 "process_alive": True})
        return

    if action in {"continuous_collection_stop", "continuous_backup_stop"}:
        try:
            send_memory_request({"action": action})
        except OSError as exc:
            respond({"error": f"continuous mode stop request failed: {exc}"},
                    "503 Service Unavailable")
            return
        respond({"state": "stopping", "enabled": True,
                 "process_alive": True})
        return

    # Check the same Auto ownership rules on legacy form posts.
    sched_file = _runtime_path(
        AUTO_SCHEDULE_STATUS_FILE, _DEFAULT_AUTO_SCHEDULE_STATUS_FILE,
        "monitor/status/auto-schedule.status.json",
    )
    sched_exists, sched_valid, raw_sched = _read_regular_json_file(sched_file)
    live_sched = (
        _sanitize_auto_schedule_payload(
            raw_sched, project=None, scope=None, activation_epoch=None, process_alive=True,
        )
        if (sched_exists and sched_valid and isinstance(raw_sched, dict))
        else None
    )

    if action == "yaml_backup":
        allowed_backup_fields = {"action", "password"} | PLATFORM_FORM_FIELD_NAMES
        if not set(fields).issubset(allowed_backup_fields):
            respond({"error": "unsupported YAML backup field"}, "400 Bad Request")
            return
        passwords = fields.get("password", [])
        has_platform_pw = any(name in fields for name in PLATFORM_FORM_FIELD_NAMES)
        if len(passwords) > 1 or (len(passwords) == 0 and not has_platform_pw):
            respond({"error": "exactly one password field is required"}, "400 Bad Request")
            return
        if live_sched is not None:
            if _reject_auto_conflict(action, live_sched):
                return
            man_bak = live_sched["manual"]["yaml_backup"]
            if man_bak.get("state") in {
                "running", "started", "attached_in_progress",
            }:
                respond(
                    {
                        "state": "attached_in_progress",
                        "reused_categories": ["config"],
                        "queued_categories": [],
                        "process_alive": True,
                        "message": "attached to in-progress config backup",
                    }
                )
                return
        if backup_busy:
            respond({"error": "another managed backup is already running"}, "409 Conflict")
            return
        if backup_cooling:
            respond({**backup_status, "error": "YAML backup is cooling down",
                     "process_alive": True}, "409 Conflict")
            return
        try:
            base_pw, platform_pws, pw_err = _extract_backup_passwords(fields)
            if pw_err:
                raise ValueError(pw_err)
            if platform_pws:
                send_yaml_backup_request(base_pw, passwords=platform_pws)
            else:
                send_yaml_backup_request(base_pw)
        except ValueError as exc:
            respond({"error": str(exc)}, "400 Bad Request")
            return
        except OSError as exc:
            respond({"error": f"YAML backup request failed: {exc}"},
                    "503 Service Unavailable")
            return
        respond({"state": "queued", "process_alive": True,
                 "message": "YAML backup requested"})
        return

    if live_sched is not None:
        if _reject_auto_conflict(action, live_sched):
            return
        man_col = live_sched["manual"]["collect"]
        if man_col.get("state") in {"running", "started", "attached_in_progress"}:
            respond(
                {
                    "state": "attached_in_progress",
                    "reused_categories": ["device", "link"],
                    "queued_categories": [],
                    "process_alive": True,
                }
            )
            return

    if action == "collect" and switch_busy:
        respond({**status, "error": "switch collection is already running",
                 "process_alive": True}, "409 Conflict")
        return
    if action == "collect" and switch_cooling:
        respond({**status, "error": "switch collection is cooling down",
                 "process_alive": True}, "409 Conflict")
        return
    try:
        write_request(action)
    except OSError as exc:
        respond({"error": str(exc)}, "500 Internal Server Error")
        return
    respond({"state": "queued", "process_alive": True,
             "message": "switch collection requested"})


if __name__ == "__main__":
    main()
