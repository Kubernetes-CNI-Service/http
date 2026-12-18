#!/usr/bin/env python3
"""Restricted CGI endpoint for independent exact-hostname ZTP requests."""

from datetime import datetime
import errno
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import sys
import uuid
from urllib.parse import parse_qs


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
REQUEST_FILE = STATUS_DIR / "manual-ztp.request.json"
STATUS_FILE = STATUS_DIR / "manual-ztp.status.json"
PID_FILE = STATUS_DIR / "manual-ztp.pid"
_DEFAULT_REQUEST_FILE = REQUEST_FILE
_DEFAULT_STATUS_FILE = STATUS_FILE
_DEFAULT_PID_FILE = PID_FILE
SAFE_HOSTNAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$")
SAFE_OPERATION_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9:._-]{0,511}$")
CONFIG_SYNC_STATES = {
    "config_sync_queued", "config_sync_running", "config_sync_success",
}
BUSY_STATES = {
    "queued", "running", "ztp_running", "time_sync_queued", "time_sync_running",
} | (CONFIG_SYNC_STATES - {"config_sync_success"})
PREVIEW_BUSY_STATES = {
    "preview_queued", "previewing", "confirm_queued", "cancel_queued",
}
ACTIVE_STATES = BUSY_STATES | PREVIEW_BUSY_STATES
CONTROL_AUTH_UNAVAILABLE_REASON = "control authentication module unavailable"
CONTROL_SCRIPT_NAMES = frozenset((
    "/monitor/control/manual-ztp",
    "/cgi-bin/manual-ztp-control",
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


def timestamp():
    return datetime.now().astimezone().isoformat(timespec="seconds")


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
        PID_FILE, _DEFAULT_PID_FILE, "monitor/status/manual-ztp.pid",
    )
    try:
        pid = int(pid_file.read_text(encoding="utf-8").strip())
        os.kill(pid, 0)
        return True, pid
    except PermissionError:
        return True, locals().get("pid")
    except (OSError, ValueError):
        return False, None


def read_json(path, default):
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
        return value if isinstance(value, dict) else default
    except (OSError, json.JSONDecodeError):
        return default


def normalize_status(value):
    if isinstance(value.get("devices"), dict):
        return value
    hostname = str(value.get("hostname") or "")
    devices = {}
    if SAFE_HOSTNAME.fullmatch(hostname) and value.get("state"):
        devices[hostname] = dict(value)
    return {
        "scope": str(value.get("scope") or ""),
        "updated_at": str(value.get("updated_at") or ""),
        "devices": devices,
    }


def _decode_queue(raw):
    try:
        value = json.loads(raw.decode("utf-8") or "{}")
    except (UnicodeError, json.JSONDecodeError):
        return []
    if not isinstance(value, dict):
        return []
    requests = value.get("requests")
    if isinstance(requests, list):
        return [item for item in requests if isinstance(item, dict)]
    if value.get("action") in {
        "trigger", "reset", "renew", "time-sync", "replace-config",
    } and value.get("hostname"):
        return [value]
    return []


def read_queue():
    request_file = _runtime_path(
        REQUEST_FILE, _DEFAULT_REQUEST_FILE,
        "monitor/status/manual-ztp.request.json",
    )
    try:
        flags = (
            os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0)
        )
        descriptor = os.open(request_file, flags)
    except OSError:
        return []
    try:
        fcntl.flock(descriptor, fcntl.LOCK_SH)
        metadata = os.fstat(descriptor)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_nlink != 1
            or metadata.st_size > 1024 * 1024
        ):
            return []
        return _decode_queue(os.read(descriptor, 1024 * 1024))
    finally:
        fcntl.flock(descriptor, fcntl.LOCK_UN)
        os.close(descriptor)


def enqueue_request(
    hostname, action="trigger", operation_id="", trigger_id="", phase="preview",
):
    request_file = _runtime_path(
        REQUEST_FILE, _DEFAULT_REQUEST_FILE,
        "monitor/status/manual-ztp.request.json",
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
        if metadata.st_size > 1024 * 1024:
            raise OSError(errno.EFBIG, "manual ZTP request queue is too large")
        os.lseek(descriptor, 0, os.SEEK_SET)
        requests = _decode_queue(os.read(descriptor, 1024 * 1024))
        if any(
            str(item.get("hostname") or "").casefold() == hostname.casefold()
            for item in requests
        ):
            return False
        if len(requests) >= 256:
            raise OSError(errno.ENOSPC, "manual ZTP request queue is full")
        operation_id = operation_id or f"web:{uuid.uuid4().hex}"
        trigger_id = trigger_id or f"{operation_id}:{hostname}"
        requests.append({
            "action": action, "hostname": hostname,
            "phase": phase,
            "requested_at": timestamp(),
            "operation_id": operation_id, "trigger_id": trigger_id,
        })
        payload = json.dumps({"requests": requests}, ensure_ascii=False) + "\n"
        os.lseek(descriptor, 0, os.SEEK_SET)
        os.ftruncate(descriptor, 0)
        os.write(descriptor, payload.encode("utf-8"))
        os.fsync(descriptor)
        return True
    finally:
        fcntl.flock(descriptor, fcntl.LOCK_UN)
        os.close(descriptor)


def status_with_queue():
    status_file = _runtime_path(
        STATUS_FILE, _DEFAULT_STATUS_FILE,
        "monitor/status/manual-ztp.status.json",
    )
    status = normalize_status(read_json(status_file, {}))
    devices = dict(status.get("devices") or {})
    for request in read_queue():
        hostname = str(request.get("hostname") or "")
        if not SAFE_HOSTNAME.fullmatch(hostname):
            continue
        previous = devices.get(hostname, {})
        if previous.get("state") not in ACTIVE_STATES:
            phase = str(request.get("phase") or "preview")
            queued_state = {
                "confirm": "confirm_queued", "cancel": "cancel_queued",
                "time_sync": "time_sync_queued",
                "config_sync": "config_sync_queued",
            }.get(phase, "preview_queued")
            if phase == "confirm" and request.get("action") == "replace-config":
                queued_state = "config_sync_queued"
            devices[hostname] = {
                **(previous if phase in {"confirm", "cancel"} else {}),
                "state": queued_state,
                "phase": phase, "hostname": hostname,
                "requested_at": str(request.get("requested_at") or ""),
                "requested_operation": str(request.get("action") or "trigger"),
                "operation": (
                    "reset" if request.get("action") == "reset"
                    else "time-sync" if request.get("action") == "time-sync"
                    else "replace-config"
                    if request.get("action") == "replace-config"
                    else "ztp"
                ),
                "operation_id": str(request.get("operation_id") or ""),
                "trigger_id": str(request.get("trigger_id") or ""),
            }
    status["devices"] = devices
    return status


def respond(payload, status="200 OK"):
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    print(f"Status: {status}\r")
    print("Content-Type: application/json; charset=utf-8\r")
    print("Cache-Control: no-store\r")
    print(f"Content-Length: {len(body)}\r")
    print("\r")
    sys.stdout.flush()
    sys.stdout.buffer.write(body)


def exact_preview_matches(device_status, operation_id, trigger_id):
    return bool(
        isinstance(device_status, dict)
        and device_status.get("state") == "preview_ready"
        and str(device_status.get("operation_id") or "") == operation_id
        and str(device_status.get("trigger_id") or "") == trigger_id
    )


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
        if os.environ.get("HTTP_X_REQUESTED_WITH") != "ManualZTPControl":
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
    current = status_with_queue()
    if method == "GET":
        respond({**current, "process_alive": alive})
        return
    try:
        length = max(0, min(int(os.environ.get("CONTENT_LENGTH", "0")), 1024))
    except ValueError:
        length = 0
    form = parse_qs(sys.stdin.read(length))
    action = form.get("action", [""])[0].strip().casefold()
    hostname = form.get("hostname", [""])[0].strip()
    if not SAFE_HOSTNAME.fullmatch(hostname):
        respond({"error": "hostname must be valid"}, "400 Bad Request")
        return
    if not alive:
        respond({"error": "manual ZTP worker is not running", "state": "stopped"}, "409 Conflict")
        return
    device_status = next((
        value for name, value in current.get("devices", {}).items()
        if str(name).casefold() == hostname.casefold() and isinstance(value, dict)
    ), {})
    if action in {"confirm", "cancel"}:
        operation_id = form.get("operation_id", [""])[0].strip()
        trigger_id = form.get("trigger_id", [""])[0].strip()
        if not (
            SAFE_OPERATION_ID.fullmatch(operation_id)
            and SAFE_OPERATION_ID.fullmatch(trigger_id)
        ):
            respond({
                "error": f"{action} requires valid operation_id and trigger_id"
            }, "400 Bad Request")
            return
        if not exact_preview_matches(device_status, operation_id, trigger_id):
            respond({
                **current, "process_alive": True,
                "error": "preview-ready state or operation identifiers do not match",
            }, "409 Conflict")
            return
        operation = str(device_status.get("requested_operation") or "")
        if operation not in {"trigger", "reset", "renew", "replace-config"}:
            respond({"error": "preview state has invalid operation"}, "409 Conflict")
            return
        if action == "cancel":
            phase = "cancel"
        else:
            phase = "confirm"
    if action == "confirm":
        preview_fingerprint = (
            device_status.get("preview_fingerprint")
            if isinstance(device_status.get("preview_fingerprint"), dict) else {}
        )
        if not all(
            str(preview_fingerprint.get(field) or "")
            for field in (
                "current_sha256", "expected_sha256", "published_release_dir",
                "effective_operation", "transport_ip", "interface",
            )
        ):
            respond({
                **current, "process_alive": True,
                "error": "preview-ready state has no complete server-side fingerprint",
            }, "409 Conflict")
            return
    elif action == "cancel":
        # Exact preview identity was validated above.  The worker performs the
        # state transition so CGI and worker never race while writing status.
        pass
    elif action == "preview":
        operation = form.get("operation", [""])[0].strip().casefold()
        if operation not in {"trigger", "reset", "renew", "replace-config"}:
            respond({
                "error": (
                    "preview requires operation="
                    "trigger/reset/renew/replace-config"
                ),
            }, "400 Bad Request")
            return
        operation_id = f"web:{uuid.uuid4().hex}"
        trigger_id = f"{operation_id}:{hostname}"
        phase = "preview"
    elif action == "time-sync":
        operation = "time-sync"
        operation_id = f"web:{uuid.uuid4().hex}"
        trigger_id = f"{operation_id}:{hostname}"
        phase = "time_sync"
    elif action == "replace-config":
        operation = "replace-config"
        operation_id = f"web:{uuid.uuid4().hex}"
        trigger_id = f"{operation_id}:{hostname}"
        phase = "preview"
    elif action in {"trigger", "reset", "renew"}:
        # Compatibility-safe behavior for an older page: the first click now
        # performs preview only and can never mutate a switch.
        operation = action
        operation_id = f"web:{uuid.uuid4().hex}"
        trigger_id = f"{operation_id}:{hostname}"
        phase = "preview"
    else:
        respond({
            "error": (
                "action must be preview/confirm/cancel/time-sync/replace-config"
            ),
        }, "400 Bad Request")
        return
    if device_status.get("state") in ACTIVE_STATES:
        respond({
            **current, "process_alive": True,
            "error": f"manual ZTP preview/operation is already active for {hostname}",
        }, "409 Conflict")
        return
    try:
        queued = enqueue_request(
            hostname, operation, operation_id, trigger_id, phase,
        )
    except OSError as exc:
        respond({"error": str(exc)}, "500 Internal Server Error")
        return
    if not queued:
        respond({
            **status_with_queue(), "process_alive": True,
            "error": f"manual ZTP is already queued for {hostname}",
        }, "409 Conflict")
        return
    updated = status_with_queue()
    respond({
        **updated, "process_alive": True,
        "request": {
            "phase": phase, "hostname": hostname,
            "requested_operation": operation,
            "operation_id": operation_id, "trigger_id": trigger_id,
        },
    })


if __name__ == "__main__":
    main()
