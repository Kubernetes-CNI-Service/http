#!/usr/bin/env python3
"""Restricted CGI endpoint for the independent Switch Status collector."""

import errno
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import math
import re
import socket
import stat
import sys
import time
from urllib.parse import parse_qs


# This CGI is installed as one byte-identical standalone file under
# /usr/lib/cgi-bin.  These four deployment-contract limits therefore remain
# explicit local literals; tests bind them to the shared worker/UI contract.
MIN_CONTINUOUS_INTERVAL_MINUTES = 10
MAX_CONTINUOUS_INTERVAL_MINUTES = 240
MIN_CONTINUOUS_BACKUP_INTERVAL_MINUTES = 60
MAX_CONTINUOUS_BACKUP_INTERVAL_MINUTES = 1440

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
YAML_BACKUP_SOCKET = STATUS_DIR / ".yaml-backup.sock"
_DEFAULT_REQUEST_FILE = REQUEST_FILE
_DEFAULT_STATUS_FILE = STATUS_FILE
_DEFAULT_PID_FILE = PID_FILE
_DEFAULT_YAML_BACKUP_STATUS_FILE = YAML_BACKUP_STATUS_FILE
_DEFAULT_CONTINUOUS_STATUS_FILE = CONTINUOUS_STATUS_FILE
_DEFAULT_CONTINUOUS_BACKUP_STATUS_FILE = CONTINUOUS_BACKUP_STATUS_FILE
_DEFAULT_YAML_BACKUP_SOCKET = YAML_BACKUP_SOCKET
MAX_PASSWORD_BYTES = 1024
PLATFORM_PASSWORD_FIELDS = ("eth", "ib", "nvl")
PLATFORM_FORM_FIELD_NAMES = frozenset(f"{name}_password" for name in PLATFORM_PASSWORD_FIELDS)
CONTROL_AUTH_UNAVAILABLE_REASON = "control authentication module unavailable"
CONTROL_SCRIPT_NAMES = frozenset((
    "/monitor/control/switch-collection",
    "/cgi-bin/switch-collection-control",
))


def _runtime_path(current_value, default_value, relative):
    if current_value != default_value:
        return current_value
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


def validate_yaml_backup_password(value):
    if not isinstance(value, str):
        raise ValueError("password must be text")
    encoded = value.encode("utf-8")
    if len(encoded) > MAX_PASSWORD_BYTES:
        raise ValueError("password exceeds 1024 bytes")
    if any(marker in value for marker in ("\x00", "\r", "\n")):
        raise ValueError("password contains a forbidden control character")
    return value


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
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as endpoint:
        sent = endpoint.sendto(payload, str(socket_path))
    if sent != len(payload):
        raise OSError(errno.EIO, "incomplete YAML backup request")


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
            plat: overrides.get(plat, base_password)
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


def respond(payload, status="200 OK"):
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    print(f"Status: {status}\r")
    print("Content-Type: application/json; charset=utf-8\r")
    print("Cache-Control: no-store\r")
    print(f"Content-Length: {len(body)}\r")
    print("\r")
    sys.stdout.flush()
    sys.stdout.buffer.write(body)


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
    alive, pid = process_state()
    status = collection_status()
    backup_status = yaml_backup_status()
    recurring_collection_status = continuous_collection_status()
    recurring_backup_status = continuous_backup_status()
    pending = request_action()
    if alive and pending == "collect" and status.get("state") != "collecting":
        status = {**status, "state": "queued"}
    if method == "GET":
        query = parse_qs(os.environ.get("QUERY_STRING", ""), keep_blank_values=True)
        view_values = query.get("view", [""])
        if len(view_values) != 1 or view_values[0] not in {
            "", "switch", "yaml_backup", "continuous",
            "continuous_collection", "continuous_backup",
        }:
            respond({"error": "invalid status view"}, "400 Bad Request")
            return
        selected = {
            "yaml_backup": backup_status,
            "continuous": recurring_collection_status,
            "continuous_collection": recurring_collection_status,
            "continuous_backup": recurring_backup_status,
        }.get(view_values[0], status)
        respond({**selected, "process_alive": alive})
        return
    try:
        length = int(os.environ.get("CONTENT_LENGTH", "0"))
    except ValueError:
        length = -1
    if length < 0 or length > 4096:
        respond({"error": "invalid request length"}, "400 Bad Request")
        return
    fields = parse_qs(sys.stdin.read(length), keep_blank_values=True)
    actions = fields.get("action", [])
    if len(actions) != 1 or actions[0] not in {
        "collect", "yaml_backup",
        "continuous_collection_start", "continuous_collection_stop",
        "continuous_backup_start", "continuous_backup_stop",
    }:
        respond(
            {"error": "unsupported collection action"},
            "400 Bad Request",
        )
        return
    action = actions[0]
    if not alive:
        respond({"error": "switch collection worker is not running",
                 "state": "stopped", "process_alive": False}, "409 Conflict")
        return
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
    if action == "collect" and continuous_collection_enabled:
        respond({"error": "manual collection is disabled during continuous collection",
                 "process_alive": True}, "409 Conflict")
        return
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
        if continuous_backup_enabled:
            respond({"error": "manual backup is disabled during continuous backup",
                     "process_alive": True}, "409 Conflict")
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
