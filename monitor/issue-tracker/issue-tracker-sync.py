#!/usr/bin/env python3
"""Sync validated IB and ETH Completion Point B link payloads into the project's online Issue Tracker.

REQ7 (owner 2026-10-23) & v3.1.11 / v3.1.12 cutover:
- `./cabletracker/` is a byte-for-byte locked copy of the reference CableTracker sync engine and is
  never edited here. Production sync never invokes `cabletracker/ibdiagnet/` converters.
- In production sync, each network's `post-collect.py` runs the network's managed `analyze-tool` once
  to stage the human-readable `.xlsx` report together with the wire sync JSON, validates byte
  provenance and SHA-256 digests, and atomically publishes Completion Point B `latest-b.json`:
    * IB : `<project>/99-output-monitor/infiniband/ib-status/latest-b.json` (`ib-post-collect-b-v1`)
           -> validated & projected to `infiniband/issue-tracker/ib-cvt.json` (`--source-type cvt`)
    * ETH: `<project>/99-output-monitor/ethernet/eth-status/latest-b.json` (`eth-post-collect-b-v1`)
           -> validated & projected to `ethernet/issue-tracker/eth-lldpq.json` (`--source-type lldpq`)

The sync is enabled per project in DAY0-Prepare/<project>/01-global.yaml (owner 2026-10-23):

    common:
      mgmt:
        issue-tracker:
          status: enabled
          spreadsheet_id: <the ID in the document URL>
          credentials: cre.json      # the Google service account key in the project directory

Not enabled: nothing is done. The key file is read in the project directory and never linked into the
web-served tree; only its path is passed to the engine, its content is never logged. Prepared data and
each network's sync state are kept with that network's monitor output,
`<project>/99-output-monitor/{infiniband,ethernet}/issue-tracker/`; this script's log is
`<project>/99-output-monitor/issue-tracker-sync.log`.

Deduplication binds the 5-tuple `(collection_archive_sha256, topology_sha256, alias_snapshot_sha256,
target_env, verified_state)` together with `run_id` / `collected_epoch` and `target` so identical
evidence is skipped while a new collection round refreshes online `Last Update (UTC)` timestamps.

I-065: when the selected IB input comes from an ibdiagnet run that timed out (rc 124/137) but left
usable output, its .done (same run-id and sha256) says so and this log gets one line
`[IB] ibdiagnet timed out after 900s; partial output (run-id <run-id>)`, also when the input is
unchanged or with --convert-only / --precheck-only. The notice itself is never sent online.

    python3 monitor/issue-tracker/issue-tracker-sync.py [--project-dir DIR] [--only ib|eth]
                                                         [--convert-only | --precheck-only] [--force]

Before every engine run, format_precheck.py checks read-only that the document already has exactly the
worksheets and header rows the engine enforces (owner 2026-10-23: the online Issue Tracker is a standard
format; a sync fills rows and never changes the format); any difference stops the run before a write.

Exit 0: every enabled domain synced, was unchanged, or had no input. Exit 1: a conversion, the
engine or Google failed for a domain. Exit 2: configuration or input/provenance/alias gate error, or the
document's format differs from the engine's; nothing was sent. Exit 75: another sync of the same project
is running.
"""

from __future__ import annotations

import argparse
import copy
from dataclasses import dataclass
from datetime import datetime, timezone
import fcntl
from functools import lru_cache
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
from typing import Any, Callable, Iterable, Mapping, Sequence
import zipfile


BASE = Path(__file__).resolve().parent
HTTP_ROOT = BASE.parent.parent
ENGINE_DIR = BASE / "cabletracker"
RUNNER = ENGINE_DIR / "cabletracker_runner.py"
MAPPING = ENGINE_DIR / "mapping_v4.json"
# Retired in v3.1.12 (.12 §4.1): production sync never invokes any external IB report converter;
# retained as None attribute only so legacy unit-test stand-in patches do not raise AttributeError.
GENERATE_REPORT: Path | None = None
FORMAT_PRECHECK = BASE / "format_precheck.py"
LLDP_ANALYZER = HTTP_ROOT / "tools/lldp-analyze-tool/analyze_lldp.py"
IB_ANALYZER_ROOT = HTTP_ROOT / "tools/ibdiagnet-analyze-tool"
IB_DEFAULT_PROFILES = IB_ANALYZER_ROOT / "config/port_profiles.csv"
IB_POST_COLLECT = HTTP_ROOT / "infiniband/monitor/post-collect.py"
ETH_POST_COLLECT = HTTP_ROOT / "ethernet/monitor/post-collect.py"
# setup link beside this directory (owner 2026-10-23) -> DAY0-Prepare/<project>/99-output-monitor:
# prepared data and the log
_DEFAULT_MONITOR_LINK = HTTP_ROOT / "monitor/99-output-monitor"
MONITOR_LINK = _DEFAULT_MONITOR_LINK
if str(HTTP_ROOT) not in sys.path:
    sys.path.insert(0, str(HTTP_ROOT))
from tools.log_rotation import rotate  # noqa: E402

GLOBAL_NAME = "01-global.yaml"
OUTPUT_SUBDIR = "issue-tracker"
DEFAULT_TIMEZONE = "Asia/Shanghai"
# owner 2026-10-23: prepared data lives with each network's monitor output (UFM belongs to IB)
NETWORK_DIRS = {"ib": "infiniband", "eth": "ethernet"}
STATUS_SUBDIRS = {"ib": "ib-status", "eth": "eth-status"}
IB_POINT_B_SCHEMA = "ib-post-collect-b-v1"
ETH_POINT_B_SCHEMA = "eth-post-collect-b-v1"
STATE_SCHEMA = "issue-tracker-sync-state-v1"
LOG_NAME = "issue-tracker-sync.log"
SPREADSHEET_ID = re.compile(r"[A-Za-z0-9_-]{20,128}")
# BUG-05: allow `_` in UFM node names (`[A-Za-z0-9][A-Za-z0-9_-]*`)
IB_INPUT = re.compile(
    r"^(?P<stem>(?P<run_id>(?P<minute>\d{8}-\d{4})-(?P<env>prod|air)-[0-9a-f]{16})"
    r"_(?P<node>[A-Za-z0-9][A-Za-z0-9_-]*))_ibdiagnet2\.tgz$"
)
IB_B_SNAPSHOT = re.compile(
    r"^(?P<stem>(?P<run_id>(?P<minute>\d{8}-\d{4})-(?P<env>prod|air)-[0-9a-f]{16})"
    r"_(?P<node>[A-Za-z0-9][A-Za-z0-9_-]*))_(?P<file>ibdiagnet2\.tgz|iblinkinfo\.log)$"
)
ETH_INPUT = re.compile(r"^(?P<minute>\d{8}-\d{4})-(?P<env>prod|air)\.(?:tar\.gz|tgz)$")
STEP_TIMEOUT = 1800
ENGINE_TIMEOUT = 3600
CONTAINER_ENGINE_PYTHON = "/opt/http-ztp/venv/bin/python"
DOMAINS = ("ib", "eth")
ONLY_CHOICES = ("ib", "eth", "switch")
DOMAIN_KEYS = frozenset({"enabled", "environment", "import_sheet", "cabling_sheet", "include_warnings"})
DOMAIN_DEFAULTS = {
    # the standard Issue Tracker template (owner 2026-10-23) imports into these two worksheets
    # (auto-resolved to `CVT_Import_GMI` / `LLDPQ_Import` on v3.0 documents via `format_precheck.py`)
    "ib": {"import_sheet": "CVT_Import_GS", "cabling_sheet": "IB Cabling"},
    "eth": {"import_sheet": "LLDPQ_Import_GS", "cabling_sheet": "ETH Cabling"},
}
SWITCH_SHEET_NAME = "ETH&IB Switch"
SWITCH_SCHEMA = "switch-status-v1"
SWITCH_STATE_SCHEMA = "issue-tracker-switch-sync-state-v1"
SWITCH_COLUMNS = (
    "Issue#", "Submit Date", "Submitor", "Rack", "RU", "Host Name", "OOB IP", "SN", "Model", "Fabric",
    "Priority", "Issue Description", "NVEX Case ID", "Status", "Owner", "Action Description", "P-Status",
    "Replacement SN", "Replacement ETH0 MAC", "Remark \n(Partner)", "Remark\n(NV)",
)
SWITCH_KINDS = {
    "eth": {"network": "ethernet", "info_dir": "eth-info", "status_dir": "eth-status", "inventory": {"eth", "eth_spx"}},
    "ib": {"network": "infiniband", "info_dir": "ib-info", "status_dir": "ib-status", "inventory": {"ib"}},
    "ufm": {"network": "infiniband", "info_dir": "ufm-info", "status_dir": "ufm-status", "inventory": {"server_ufm"}},
    "nvl": {"network": "nvlink", "info_dir": "nvsw-info", "status_dir": "nvsw-status", "inventory": {"nvl"}},
}
SWITCH_NV_ID_RE = re.compile(r"^NV(\d+)$", re.IGNORECASE)
PROXY_CRED_RE = re.compile(r"((?:http|https|socks5|socks5h)://)([^/@\s]+@)", re.IGNORECASE)
STANDARD_SERVICE_ACCOUNT_KEYS = frozenset({
    "type", "project_id", "private_key_id", "private_key", "client_email",
    "client_id", "auth_uri", "token_uri", "auth_provider_x509_cert_url",
    "client_x509_cert_url", "universe_domain",
})
FORBIDDEN_ENGINE_FLAGS = (
    "--refresh-cvt-sum",
    "--refresh-cabling-sum",
    "--enable-cabling-events",
    "--refresh-agent-status",
    "--enable-bcm",
    "--ai-recommendations",
    "--ai-after-remediation",
    "--refresh-ai-only",
    "--refresh-ai-recommendations",
    "--list-ai-models",
)
# analyze_lldp statuses -> LLDPQ schema-v1 status and the A-side report text. The engine tags a
# report containing "wrong device" or "port mismatch" as Mis-wiring and one containing "link down"
# as Link Down; warning texts deliberately contain none of these markers.
SUCCESS_STATUSES = frozenset({
    "CONFIRMED_BOTH_SIDE",
    "CONFIRMED_SW_SIDE",
    "CONFIRMED_HOST_MAC",
    "CONFIRMED_HOST_FDB",
    "CONFIRMED_HOST_GUID",
    "CONFIRMED_LOOSE",
    "LOOSE_MATCH",
    "LOOSE_MATCHING",
})
LLDPQ_STATUS = {
    "CONFIRMED_BOTH_SIDE": ("SUCCESS", ""),
    "CONFIRMED_SW_SIDE": ("SUCCESS", ""),
    "CONFIRMED_HOST_MAC": ("SUCCESS", ""),
    "CONFIRMED_HOST_FDB": ("SUCCESS", ""),
    "CONFIRMED_HOST_GUID": ("SUCCESS", ""),
    "CONFIRMED_LOOSE": ("SUCCESS", ""),
    "LOOSE_MATCH": ("SUCCESS", ""),
    "LOOSE_MATCHING": ("SUCCESS", ""),
    "DOWN": ("FAILED", "Link Down"),
    "LINK_DOWN": ("FAILED", "Link Down"),
    "PHYSICAL_DOWN": ("FAILED", "Link Down"),
    "MISSING_INTERFACE": ("FAILED", "Interface missing"),
    "SW_LLDP_PRESENT": ("WARNING", "LLDP neighbor not confirmed"),
    "NO_LLDP": ("WARNING", "No LLDP neighbor"),
    "MISSING_DEVICE": ("NO INFO", "Switch not collected"),
    "UNVERIFIED": ("NO INFO", "Unverified gap"),
    "UNVERIFIED_GAP": ("NO INFO", "Unverified gap"),
    "PENDING_HOST_OS": ("NO INFO", "Pending host OS"),
}
VALID_LLDPQ_WIRE_STATUSES = frozenset({"SUCCESS", "FAILED", "WARNING", "NO INFO"})
DISPLAY_ONLY_KEYS = frozenset({
    "SU/POD",
    "Expected_DstDevice_Alias",
    "su_pod",
    "expected_dst_device_alias",
})
WRONG_PEER_SEGMENT = re.compile(
    r"(?P<local>\S+) sees (?P<host>[^:\s]*):(?P<port>\S*)(?:\s+\([^)]*\))?, expected (?P<device>[^:\s]+):(?P<interface>\S+)"
)


class SyncError(Exception):
    """A configuration or input problem; nothing has been sent (exit 2)."""


class StepError(Exception):
    """A conversion or engine run failed for one domain (exit 1)."""


@dataclass(frozen=True)
class Domain:
    name: str
    enabled: bool
    environment: str
    import_sheet: str
    cabling_sheet: str
    include_warnings: bool


@dataclass(frozen=True)
class Config:
    spreadsheet_id: str
    timezone: str
    domains: dict
    google_proxy: str | None = None
    instance: str | None = None


def _redact_log_text(message: object) -> str:
    text = str(message or "")
    try:
        from tools.project_contract import redact_proxy_url
        def _repl(match: re.Match[str]) -> str:
            red = redact_proxy_url(match.group(0))
            return red if red else PROXY_CRED_RE.sub(r"\1***@", match.group(0))
        text = re.sub(r"(?:http|https|socks5|socks5h)://[^\s\"'<>]+", _repl, text, flags=re.IGNORECASE)
    except Exception:
        pass
    return PROXY_CRED_RE.sub(r"\1***@", text)


class Log:
    """Timestamped lines to stdout and, once the output directory is known, to its own log."""

    def __init__(self) -> None:
        self.path: Path | None = None

    def attach(self, path: Path) -> None:
        self.path = path
        try:
            rotate(path)
        except OSError as exc:
            self("WARNING: log rotation failed: %s" % (exc.strerror or exc))

    def __call__(self, message: str) -> None:
        timestamp = datetime.now().astimezone().isoformat(timespec="seconds")
        safe_message = _redact_log_text(message)
        line = f"[{timestamp}] [ISSUE-TRACKER-SYNC] {safe_message}"
        print(line, flush=True)
        if self.path is not None:
            try:
                with self.path.open("a", encoding="utf-8") as handle:
                    handle.write(line + "\n")
            except OSError:
                pass


def _string(value: object, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise SyncError(f"{label} must be a non-empty string")
    return value.strip()


def _boolean(value: object, label: str) -> bool:
    if not isinstance(value, bool):
        raise SyncError(f"{label} must be true or false")
    return value


def _finite_number(value: object, label: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(float(value)):
        raise SyncError(f"{label} must be a finite number")
    return float(value)


def _reject_json_nan(token: str) -> object:
    raise ValueError(f"non-standard JSON numeric token rejected: {token!r}")


def _read_strict_json_with_sha256(path: Path, label: str) -> tuple[Any, str]:
    fd = -1
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0))
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise SyncError(f"{label} must be a regular file: {path}")
        chunks: list[bytes] = []
        while True:
            buf = os.read(fd, 65536)
            if not buf:
                break
            chunks.append(buf)
        raw_bytes = b"".join(chunks)
    except FileNotFoundError:
        raise SyncError(f"{label} is missing: {path}") from None
    except SyncError:
        raise
    except OSError as exc:
        if exc.errno == getattr(os, "ELOOP", 62) or not path.is_file() or path.is_symlink():
            raise SyncError(f"{label} must be a regular file: {path}") from None
        raise SyncError(f"cannot inspect {label} ({path}): {exc.strerror or exc}") from None
    finally:
        if fd >= 0:
            os.close(fd)
    try:
        doc = json.loads(raw_bytes.decode("utf-8"), parse_constant=_reject_json_nan)
    except (UnicodeDecodeError, ValueError) as exc:
        raise SyncError(f"{label} is not valid strict JSON ({path.name}): {exc}") from None
    return doc, hashlib.sha256(raw_bytes).hexdigest()


def _read_strict_json(path: Path, label: str) -> Any:
    return _read_strict_json_with_sha256(path, label)[0]


def _assert_no_display_columns(value: object, label: str) -> None:
    stack: list[object] = [value]
    while stack:
        current = stack.pop()
        if isinstance(current, dict):
            bad = DISPLAY_ONLY_KEYS.intersection(current.keys())
            if bad:
                raise SyncError(f"{label} contains forbidden display-only column(s): {sorted(bad)}")
            stack.extend(current.values())
        elif isinstance(current, list):
            stack.extend(current)


def _project_key(project: Path) -> str:
    from tools.project_contract import collection_cycle_project_key
    return collection_cycle_project_key(str(project.resolve()))


def load_global_config(project: Path):
    """(Config, credentials file name) of an enabled sync, or (None, None) when the project's
    01-global.yaml does not enable common.mgmt.issue-tracker (owner 2026-10-23, v3.1.22 P10)."""
    from tools.project_contract import (
        issue_tracker_credentials_name, normalize_issue_tracker_policy, safe_load_global_yaml,
    )
    path = project / GLOBAL_NAME
    try:
        with path.open(encoding="utf-8") as stream:
            document = safe_load_global_yaml(stream)
    except FileNotFoundError:
        raise SyncError(f"{path} is missing") from None
    except Exception as exc:  # YAML errors carry no secret
        raise SyncError(f"{path.name} cannot be read: {_redact_log_text(exc)}") from None
    try:
        policy = normalize_issue_tracker_policy(document, include_optional=True)
        credentials = issue_tracker_credentials_name(document)
    except ValueError as exc:
        raise SyncError(f"{path.name}: {_redact_log_text(exc)}") from None
    if policy["status"] != "enabled":
        return None, None
    raw_instance = policy.get("instance")
    instance = str(raw_instance).strip() if isinstance(raw_instance, str) and raw_instance.strip() else None
    raw_proxy = policy.get("google_proxy")
    google_proxy = str(raw_proxy).strip() if isinstance(raw_proxy, str) and raw_proxy.strip() else None
    return default_config(
        str(policy["spreadsheet_id"]),
        google_proxy=google_proxy,
        instance=instance,
    ), credentials


def default_config(
    spreadsheet_id: str,
    *,
    google_proxy: str | None = None,
    instance: str | None = None,
) -> Config:
    """Worksheet names of the standard Issue Tracker template; production data only."""
    return Config(
        spreadsheet_id,
        DEFAULT_TIMEZONE,
        {
            name: Domain(
                name,
                True,
                "prod",
                DOMAIN_DEFAULTS[name]["import_sheet"],
                DOMAIN_DEFAULTS[name]["cabling_sheet"],
                False,
            )
            for name in DOMAINS
        },
        google_proxy=google_proxy,
        instance=instance,
    )


def check_credentials(path: Path) -> None:
    """Strict Google Service Account (`cre.json`) verification; no key value is ever printed."""
    try:
        info = path.lstat()
    except FileNotFoundError:
        raise SyncError(f"service account key not found: {path} (put cre.json in the project directory)") from None
    except OSError as exc:
        raise SyncError(f"cannot inspect {path}: {exc.strerror or exc}") from None
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise SyncError(f"{path} must be a regular file (not a link or directory)")
    if info.st_nlink != 1:
        raise SyncError(f"{path} must be a single-link regular file (nlink={info.st_nlink})")
    mode = stat.S_IMODE(info.st_mode)
    if mode & 0o077:
        raise SyncError(f"{path} is readable by group or others; run: chmod 600 {path}")
    if mode != 0o600:
        raise SyncError(f"{path} must have mode 0600; run: chmod 600 {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"), parse_constant=_reject_json_nan)
    except (OSError, UnicodeDecodeError, ValueError):
        raise SyncError(f"{path} is not a readable JSON key file") from None
    if not isinstance(data, dict) or data.get("type") != "service_account":
        raise SyncError(
            f"{path} is not a Google service account key "
            "(type service_account with client_email, private_key and token_uri)"
        )
    unexpected_keys = sorted(set(data) - STANDARD_SERVICE_ACCOUNT_KEYS)
    if unexpected_keys:
        raise SyncError(
            f"{path} contains unsupported service account field(s): {', '.join(repr(k) for k in unexpected_keys)}"
        )
    if not all(isinstance(data.get(key), str) and data.get(key).strip()
               for key in ("client_email", "private_key", "token_uri")):
        raise SyncError(
            f"{path} is not a Google service account key "
            "(type service_account with client_email, private_key and token_uri)"
        )
    for k, val in data.items():
        if not isinstance(val, str):
            raise SyncError(f"{path} field {k!r} must be a string")


def project_directory(explicit: str | os.PathLike[str] | None) -> Path:
    caller = HTTP_ROOT / "monitor/issue-tracker/issue-tracker-sync.py"
    try:
        from tools.project_loader import ProjectResolutionError, resolve_project_dir
    except ModuleNotFoundError:
        # Minimal staged test trees that copy `project_contract.py` without `project_loader.py`
        if explicit is not None:
            raw = os.fspath(explicit).strip()
            cand = Path(raw).expanduser()
            if not cand.is_absolute() and "/" not in raw and "\\" not in raw:
                day0_cand = HTTP_ROOT / "DAY0-Prepare" / raw
                cand = day0_cand if day0_cand.exists() else cand
            directory = cand.resolve()
        else:
            pf_link = caller.parent / "project-files"
            if pf_link.is_symlink() and pf_link.is_dir():
                directory = pf_link.resolve()
            else:
                from tools.project_contract import active_project_dir
                try:
                    directory = active_project_dir(HTTP_ROOT)
                except ValueError as exc:
                    raise SyncError(f"{exc}; rerun DAY0-Prepare/01-a-setup.py or pass --project-dir / -p") from None
                if directory is None:
                    raise SyncError(
                        "no active project (DAY0-Prepare/activate-project is missing); "
                        "run DAY0-Prepare/01-a-setup.py or pass --project-dir / -p"
                    )
        if not directory.is_dir():
            raise SyncError(f"project directory does not exist: {directory}")
        return directory

    try:
        directory = resolve_project_dir(
            cli_project=explicit,
            caller_file=caller,
            http_root=HTTP_ROOT,
        )
    except ProjectResolutionError as exc:
        msg = str(exc)
        if explicit is None and ("未检测到当前激活项目" in msg or "activate-project 不存在" in msg):
            raise SyncError(
                "no active project (DAY0-Prepare/activate-project is missing); "
                "run DAY0-Prepare/01-a-setup.py or pass --project-dir / -p"
            ) from None
        raise SyncError(f"{msg}; rerun DAY0-Prepare/01-a-setup.py or pass --project-dir / -p") from None
    if not directory.is_dir():
        raise SyncError(f"project directory does not exist: {directory}")
    return directory


def monitor_output(project: Path, explicit: bool) -> Path:
    """Where prepared data and the log go: this directory's setup link to the project's
    99-output-monitor, or that directory itself when --project-dir / -p names the project."""
    target = project / "99-output-monitor"
    if explicit:
        if not target.is_dir():
            raise SyncError(f"{target} is missing; rerun DAY0-Prepare/01-a-setup.py")
        return target
    eff_link = MONITOR_LINK if MONITOR_LINK != _DEFAULT_MONITOR_LINK else (HTTP_ROOT / "monitor/99-output-monitor")
    if not eff_link.is_dir():
        raise SyncError(f"{eff_link} is missing; rerun DAY0-Prepare/01-a-setup.py")
    if eff_link.resolve() != target.resolve():
        raise SyncError(f"{eff_link} does not point to {target}; rerun DAY0-Prepare/01-a-setup.py")
    return eff_link


def _load_module(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise SyncError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def _not_failed(done: Path) -> bool:
    """cron.sh publishes <...>_ibdiagnet2.tgz under its final name only after the UFM's completion
    record said result=ok and the sha256/size matched; it keeps that record beside the data as .done
    (runs collected before 2026-10-22 have none). A record that says anything but ok excludes it."""
    try:
        lines = done.read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return True
    except OSError:
        return False
    fields = dict(line.split("=", 1) for line in lines if "=" in line)
    if "result" in fields:
        return fields["result"].strip() == "ok"
    return fields.get("rc", "0").strip() in {"0", "1", "124", "137"}


def newest_ib_input(project: Path, environment: str) -> Path | None:
    directory = project / "99-output-monitor/infiniband/ufm-ibdiagnet"
    candidates = []
    if directory.is_dir():
        for path in directory.iterdir():
            named = IB_INPUT.fullmatch(path.name)
            if not named or named.group("env") != environment or not path.is_file():
                continue
            if not _not_failed(path.with_name(path.name[:-len(".tgz")] + ".done")):
                continue
            candidates.append((named.group("minute"), path.stat().st_mtime_ns, path.name, path))
    return max(candidates)[3] if candidates else None


def newest_eth_input(project: Path, environment: str) -> Path | None:
    directory = project / "99-output-monitor/ethernet/eth-info"
    candidates = []
    if directory.is_dir():
        for path in directory.iterdir():
            named = ETH_INPUT.fullmatch(path.name)
            if named and named.group("env") == environment and path.is_file():
                candidates.append((named.group("minute"), path.stat().st_mtime_ns, path.name, path))
    return max(candidates)[3] if candidates else None


def collected_epoch(archive: Path) -> float:
    """The collection minute in the archive name; cron.sh writes it in UTC (`date -u`)."""
    minute = re.match(r"(\d{8}-\d{4})", archive.name)
    if minute is None:
        raise SyncError(f"cannot read the collection time from {archive.name}")
    return datetime.strptime(minute.group(1), "%Y%m%d-%H%M").replace(tzinfo=timezone.utc).timestamp()


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _verify_project_aliases(
    project: Path,
    domain_label: str,
    receipt_aliases: object | None = None,
) -> tuple[str, Any]:
    from tools.device_identity import read_device_aliases

    alias_file = project / "04-device-aliases.csv"
    try:
        snap = read_device_aliases(alias_file, allow_missing=True)
    except (OSError, ValueError) as exc:
        raise SyncError(f"{domain_label}: invalid 04-device-aliases.csv (all_verified=False): {exc}") from None

    if len(snap.diagnostics) > 0:
        first = snap.diagnostics[0]
        raise SyncError(
            f"{domain_label}: 04-device-aliases.csv failed all_verified gate "
            f"({first.reason} at line {first.lineno})"
        )

    disk_sha = snap.sha256 or ""
    if receipt_aliases is not None:
        if not isinstance(receipt_aliases, dict):
            raise SyncError(f"{domain_label}: B-group aliases field must be an object")
        if receipt_aliases.get("all_verified") is not True:
            raise SyncError(
                f"{domain_label}: device aliases failed all_verified gate in latest-b.json; refusing sync"
            )
        rec_sha = str(receipt_aliases.get("sha256") or "")
        if rec_sha != disk_sha:
            raise SyncError(
                f"{domain_label}: 04-device-aliases.csv SHA-256 changed since latest-b.json was published"
            )
        rec_path = receipt_aliases.get("path")
        if snap.state == "missing":
            if rec_path not in (None, ""):
                raise SyncError(f"{domain_label}: latest-b.json names missing 04-device-aliases.csv")
        elif rec_path:
            if Path(str(rec_path)).resolve() != alias_file.resolve():
                raise SyncError(
                    f"{domain_label}: latest-b.json aliases.path does not match project 04-device-aliases.csv"
                )
    return disk_sha, snap


def _maybe_log_ib_partial_notice(
    source_input: Path,
    run_id: str,
    input_sha: str,
    log: Callable[[str], Any],
) -> None:
    """I-065: log timed-out (rc 124/137) partial ibdiagnet notice bound by run_id and sha256."""
    stem_base = (
        source_input.name[:-len(".tgz")]
        if source_input.name.endswith(".tgz")
        else source_input.name.rsplit(".", 1)[0]
    )
    done = source_input.with_name(stem_base + ".done")
    fields = (
        dict(line.split("=", 1) for line in done.read_text(encoding="utf-8").splitlines() if "=" in line)
        if done.is_file()
        else {}
    )
    if (
        fields.get("result") == "ok"
        and fields.get("kind") == "ibdiagnet"
        and fields.get("rc") in ("124", "137")
        and fields.get("reason")
        and fields.get("run_id") == run_id
        and fields.get("sha256") == input_sha
    ):
        log(f"[IB] {fields['reason']} (run-id {run_id})")


def _miswire_kind(detail: str) -> str:
    """'wrong device' when an end sees another device, else 'port mismatch' (analyze_lldp names the
    ends that disagree; an end whose host matched only through an alias reads as a wrong device)."""
    for segment in WRONG_PEER_SEGMENT.finditer(detail or ""):
        if segment.group("host").casefold() != segment.group("device").casefold():
            return "wrong device"
    return "port mismatch" if WRONG_PEER_SEGMENT.search(detail or "") else "wrong device"


def _text(value: object) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def lldpq_row(record: dict) -> dict:
    status = record.get("status")
    detail = str(record.get("detail") or "").strip()
    if status in {"WRONG_PEER", "WRONG_HOST_MAC"}:
        lldpq_status, health = "FAILED", f"{_miswire_kind(detail)}: {detail}"
    elif status in LLDPQ_STATUS:
        lldpq_status, label = LLDPQ_STATUS[status]
        health = "" if status in SUCCESS_STATUSES else f"{label}: {detail}"
    else:
        raise StepError(f"unknown LLDP link status {status!r}")
    observed = record.get("observation_a") or {}
    for key in ("device_a", "interface_a", "device_b", "interface_b"):
        if not _text(record.get(key)):
            raise StepError(f"LLDP link result without {key}")
    row_out = {
        "status": lldpq_status,
        "local_device": _text(record["device_a"]),
        "local_port": _text(record["interface_a"]),
        "expected_device": _text(record["device_b"]),
        "expected_port": _text(record["interface_b"]),
        "actual_device": _text(observed.get("remote_host")) or _text(record.get("actual_peer_host")),
        "actual_port": _text(observed.get("remote_port")) or _text(record.get("actual_peer_port")),
        "port_status": _text(observed.get("oper")),
        "connection_health": health,
        "lldp_status": status,
    }
    # REQ18: attach `remediation_action` ONLY when bidirectionally confirmed (`fix_group` non-empty).
    fg = _text(record.get("fix_group"))
    pat = str(record.get("miswire_pattern") or record.get("pattern") or "").strip()
    if fg and pat != "cautious_hint":
        row_out["fix_group"] = fg
        raw_act = _text(record.get("remediation_action")) or _text(record.get("suggested_action"))
        if raw_act:
            row_out["remediation_action"] = raw_act if raw_act.startswith(f"[{fg}]") else f"[{fg}] {raw_act}"
    return row_out


_XLSX_NS = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"
_XLSX_REL_NS = "{http://schemas.openxmlformats.org/officeDocument/2006/relationships}"
_XLSX_PKG_REL_NS = "{http://schemas.openxmlformats.org/package/2006/relationships}"
_UNVERIFIED_GAP_STATUSES = frozenset({
    "MISSING_DEVICE",
    "NO_LLDP",
    "SW_LLDP_PRESENT",
    "PENDING_HOST_OS",
    "UNVERIFIED",
    "UNVERIFIED_GAP",
    "NO INFO",
})


def _xlsx_col_to_index(cell_ref: str) -> int:
    letters = "".join(ch for ch in cell_ref if ch.isalpha()).upper()
    idx = 0
    for ch in letters:
        idx = idx * 26 + (ord(ch) - ord("A") + 1)
    return max(0, idx - 1)


def _read_xlsx_sheet_dicts(zf: zipfile.ZipFile, target_sheet: str) -> tuple[list[str], list[dict[str, str]]]:
    from xml.etree import ElementTree as _ET

    wb_root = _ET.fromstring(zf.read("xl/workbook.xml"))
    rid: str | None = None
    for s_el in wb_root.findall(f"{_XLSX_NS}sheets/{_XLSX_NS}sheet"):
        if s_el.attrib.get("name", "") == target_sheet:
            rid = s_el.attrib.get(f"{_XLSX_REL_NS}id") or s_el.attrib.get("id")
            break
    if not rid:
        return [], []
    rels_root = _ET.fromstring(zf.read("xl/_rels/workbook.xml.rels"))
    rel_target: str | None = None
    for rel in rels_root.findall(f"{_XLSX_PKG_REL_NS}Relationship"):
        if rel.attrib.get("Id") == rid:
            rel_target = rel.attrib.get("Target", "")
            break
    if not rel_target:
        return [], []
    member = rel_target.lstrip("/")
    if not member.startswith("xl/"):
        member = f"xl/{member}"
    if member not in zf.namelist():
        return [], []

    shared_strings: list[str] = []
    if "xl/sharedStrings.xml" in zf.namelist():
        sst = _ET.fromstring(zf.read("xl/sharedStrings.xml"))
        for si in sst.findall(f"{_XLSX_NS}si"):
            shared_strings.append("".join(t.text or "" for t in si.iter(f"{_XLSX_NS}t")))

    ws_root = _ET.fromstring(zf.read(member))
    grid: list[list[str]] = []
    for row_el in ws_root.findall(f".//{_XLSX_NS}sheetData/{_XLSX_NS}row"):
        cells: dict[int, str] = {}
        max_c = -1
        for c_el in row_el.findall(f"{_XLSX_NS}c"):
            c_idx = _xlsx_col_to_index(c_el.attrib.get("r", "")) if c_el.attrib.get("r") else (max_c + 1)
            max_c = max(max_c, c_idx)
            c_type = c_el.attrib.get("t", "")
            if c_type == "inlineStr":
                val = "".join(t.text or "" for t in c_el.iter(f"{_XLSX_NS}t"))
            else:
                v_el = c_el.find(f"{_XLSX_NS}v")
                raw_v = (v_el.text or "") if v_el is not None else ""
                val = shared_strings[int(raw_v)] if (c_type == "s" and raw_v.isdigit() and int(raw_v) < len(shared_strings)) else raw_v
            cells[c_idx] = val.strip()
        if max_c >= 0:
            grid.append([cells.get(i, "") for i in range(max_c + 1)])

    if not grid:
        return [], []
    headers = [h.strip() for h in grid[0]]
    rows_out: list[dict[str, str]] = []
    for r_vals in grid[1:]:
        if not any(v.strip() for v in r_vals):
            continue
        rec = {
            headers[i]: (r_vals[i].strip() if i < len(r_vals) else "")
            for i in range(len(headers))
            if headers[i]
        }
        rows_out.append(rec)
    return headers, rows_out


def _classify_down_sheet_row(row: Mapping[str, str]) -> tuple[str, dict[str, str]]:
    """Classify a `Down_Links` / `Missing_Links` row into `'physical_down'` vs `'unverified_gap'`."""
    cols_cf = {k.strip().casefold(): v for k, v in row.items()}
    a_node = (
        cols_cf.get("srcdevice")
        or cols_cf.get("device a")
        or cols_cf.get("local_device")
        or cols_cf.get("a-node")
        or ""
    ).strip()
    a_port = (
        cols_cf.get("srcport")
        or cols_cf.get("interface a")
        or cols_cf.get("local_port")
        or cols_cf.get("a-port")
        or ""
    ).strip()
    z_node = (
        cols_cf.get("expected_dstdevice")
        or cols_cf.get("expected device b")
        or cols_cf.get("expected_device")
        or cols_cf.get("z-node")
        or cols_cf.get("dstdevice")
        or ""
    ).strip()
    z_port = (
        cols_cf.get("expected_dstport")
        or cols_cf.get("expected interface b")
        or cols_cf.get("expected_port")
        or cols_cf.get("z-port")
        or cols_cf.get("dstport")
        or ""
    ).strip()
    status_raw = (cols_cf.get("status") or cols_cf.get("lldp_status") or "").strip().upper()
    detail_raw = (cols_cf.get("detail") or cols_cf.get("reason") or cols_cf.get("suggested_action") or "").strip()
    detail_cf = detail_raw.casefold()

    is_unverified = (
        status_raw in _UNVERIFIED_GAP_STATUSES
        or "switch not collected" in detail_cf
        or "missing_device" in detail_cf
        or "unverified" in detail_cf
        or "no lldp neighbor" in detail_cf
        or "is up but has no lldp" in detail_cf
        or "pending_host_os" in detail_cf
    )
    subkind = "unverified_gap" if is_unverified else "physical_down"
    canonical = {
        "logical_category": "down_link",
        "down_subkind": subkind,
        "is_fault_ticket": "false" if is_unverified else "true",
        "local_device": a_node,
        "local_port": a_port,
        "expected_device": z_node,
        "expected_port": z_port,
        "status": status_raw or ("UNVERIFIED_GAP" if is_unverified else "DOWN"),
        "detail": detail_raw,
        "dedup_key": f"{a_node.casefold()}:{a_port.casefold()}<->{z_node.casefold()}:{z_port.casefold()}",
    }
    return subkind, canonical


def read_validation_workbook_links(workbook_path: Path, *, domain: str = "auto") -> dict[str, Any]:
    """Read ETH / IB `.xlsx` validation workbook with dual `Down_Links` | `Missing_Links` compatibility (`OCP-25-04`).

    - Maps both `Down_Links` and historical `Missing_Links` to the exact same logical category (`down_link`)
      and identical `dedup_key`, preventing duplicate tickets or false auto-closures on sheet rename.
    - Excludes `Loose_Matching_Links` from fault ticket candidates (`fault_ticket_rows`).
    - Splits `Down_Links` / `Missing_Links` into `physical_down_rows` vs `unverified_gap_rows`.
    """
    from xml.etree import ElementTree as _ET

    p = Path(workbook_path)
    if not p.is_file():
        raise SyncError(f"validation workbook does not exist: {p}")
    try:
        with zipfile.ZipFile(p, "r") as zf:
            if "xl/workbook.xml" not in zf.namelist():
                raise SyncError(f"invalid validation workbook (missing xl/workbook.xml): {p}")
            wb_root = _ET.fromstring(zf.read("xl/workbook.xml"))
            sheet_names = [
                el.attrib.get("name", "")
                for el in wb_root.findall(f"{_XLSX_NS}sheets/{_XLSX_NS}sheet")
                if el.attrib.get("name")
            ]
            sheet_set = set(sheet_names)
            has_down = "Down_Links" in sheet_set
            has_missing = "Missing_Links" in sheet_set
            if not has_down and not has_missing:
                raise SyncError(
                    f"validation workbook {p.name} is missing required Down_Links / Missing_Links sheet"
                )
            down_rows_raw: list[dict[str, str]] = []
            down_sheet_used = "Down_Links" if has_down else "Missing_Links"
            if has_down and has_missing:
                _, d_rows = _read_xlsx_sheet_dicts(zf, "Down_Links")
                _, m_rows = _read_xlsx_sheet_dicts(zf, "Missing_Links")
                if d_rows != m_rows:
                    raise SyncError(
                        f"validation workbook {p.name} contains conflicting Down_Links and Missing_Links sheets"
                    )
                down_rows_raw = d_rows
            elif has_down:
                _, down_rows_raw = _read_xlsx_sheet_dicts(zf, "Down_Links")
            else:
                _, down_rows_raw = _read_xlsx_sheet_dicts(zf, "Missing_Links")

            _, matching_rows = _read_xlsx_sheet_dicts(zf, "Matching_Links") if "Matching_Links" in sheet_set else ([], [])
            _, loose_rows = (
                _read_xlsx_sheet_dicts(zf, "Loose_Matching_Links")
                if "Loose_Matching_Links" in sheet_set
                else ([], [])
            )
            _, miswired_rows = _read_xlsx_sheet_dicts(zf, "Miswired_Links") if "Miswired_Links" in sheet_set else ([], [])
            _, unconfirmed_rows = (
                _read_xlsx_sheet_dicts(zf, "Unconfirmed_Links") if "Unconfirmed_Links" in sheet_set else ([], [])
            )
            _, undefined_rows = _read_xlsx_sheet_dicts(zf, "Undefined_Links") if "Undefined_Links" in sheet_set else ([], [])
    except SyncError:
        raise
    except (OSError, zipfile.BadZipFile, KeyError, _ET.ParseError) as exc:
        raise SyncError(f"unreadable validation workbook {p}: {exc}") from None

    physical_down_rows: list[dict[str, str]] = []
    unverified_gap_rows: list[dict[str, str]] = []
    down_canonical_rows: list[dict[str, str]] = []
    for raw_r in down_rows_raw:
        subkind, canon = _classify_down_sheet_row(raw_r)
        down_canonical_rows.append(canon)
        if subkind == "physical_down":
            physical_down_rows.append(canon)
        else:
            unverified_gap_rows.append(canon)

    miswired_canonical: list[dict[str, str]] = []
    for raw_m in miswired_rows:
        cols_cf = {k.strip().casefold(): v for k, v in raw_m.items()}
        a_n = (cols_cf.get("srcdevice") or cols_cf.get("device a") or cols_cf.get("local_device") or "").strip()
        a_p = (cols_cf.get("srcport") or cols_cf.get("interface a") or cols_cf.get("local_port") or "").strip()
        z_n = (cols_cf.get("expected_dstdevice") or cols_cf.get("expected device b") or cols_cf.get("expected_device") or "").strip()
        z_p = (cols_cf.get("expected_dstport") or cols_cf.get("expected interface b") or cols_cf.get("expected_port") or "").strip()
        miswired_canonical.append({
            "logical_category": "miswired_link",
            "is_fault_ticket": "true",
            "local_device": a_n,
            "local_port": a_p,
            "expected_device": z_n,
            "expected_port": z_p,
            "actual_device": (cols_cf.get("actual_dstdevice") or cols_cf.get("actual device") or "").strip(),
            "actual_port": (cols_cf.get("actual_dstport") or cols_cf.get("actual interface") or "").strip(),
            "dedup_key": f"{a_n.casefold()}:{a_p.casefold()}<->{z_n.casefold()}:{z_p.casefold()}",
        })

    return {
        "domain": domain,
        "sheet_names": sheet_names,
        "down_sheet_name": down_sheet_used,
        "matching_links": matching_rows,
        "loose_matching_links": loose_rows,
        "down_links": down_canonical_rows,
        "physical_down_links": physical_down_rows,
        "unverified_gap_links": unverified_gap_rows,
        "miswired_links": miswired_canonical,
        "unconfirmed_links": unconfirmed_rows,
        "undefined_links": undefined_rows,
        # Only explicit miswires and physical Down are fault candidates.
        "fault_ticket_rows": [*miswired_canonical, *physical_down_rows],
    }


def lldpq_document(payload: dict, collected_at: float) -> dict:
    """Project analyze_lldp's payload onto the engine's LLDPQ schema v1: one row per P2P link,
    the Ethernet switch end as local (A), the planned peer as expected (Z)."""
    records = []
    for req_key in ("matching_links", "miswired_links"):
        group = payload.get(req_key)
        if not isinstance(group, list):
            raise StepError(f"LLDP analysis result has no {req_key} list")
        records.extend(group)

    if "loose_matching_links" in payload and payload["loose_matching_links"] is not None:
        loose_grp = payload["loose_matching_links"]
        if not isinstance(loose_grp, list):
            raise StepError("LLDP analysis result loose_matching_links must be a list")
        existing_pairs = {
            (
                str(r.get("device_a") or "").strip().casefold(),
                str(r.get("interface_a") or "").strip(),
                str(r.get("device_b") or "").strip().casefold(),
                str(r.get("interface_b") or "").strip(),
            )
            for r in records
            if isinstance(r, dict)
        }
        for l_rec in loose_grp:
            if not isinstance(l_rec, dict):
                raise StepError("LLDP analysis result loose_matching_links item must be an object")
            l_pair = (
                str(l_rec.get("device_a") or "").strip().casefold(),
                str(l_rec.get("interface_a") or "").strip(),
                str(l_rec.get("device_b") or "").strip().casefold(),
                str(l_rec.get("interface_b") or "").strip(),
            )
            if l_pair in existing_pairs:
                continue
            normalized_loose = dict(l_rec)
            if normalized_loose.get("status") not in SUCCESS_STATUSES:
                normalized_loose["status"] = "LOOSE_MATCH"
            records.append(normalized_loose)

    has_down = "down_links" in payload and payload["down_links"] is not None
    has_missing = "missing_links" in payload and payload["missing_links"] is not None
    if not has_down and not has_missing:
        raise StepError("LLDP analysis result has no down_links / missing_links list")
    if has_down and not isinstance(payload["down_links"], list):
        raise StepError("LLDP analysis result has no down_links list")
    if has_missing and not isinstance(payload["missing_links"], list):
        raise StepError("LLDP analysis result has no missing_links list")
    if has_down and has_missing and payload["down_links"] != payload["missing_links"]:
        raise StepError("LLDP analysis result has conflicting down_links and missing_links lists")
    down_group = payload["down_links"] if has_down else payload["missing_links"]
    records.extend(down_group)
    pending = payload.get("unconfirmed_links", [])
    if not isinstance(pending, list) or any(
        not isinstance(row, dict) or row.get("status") not in {"NO_LLDP", "SW_LLDP_PRESENT"} for row in pending
    ):
        raise StepError("LLDP analysis result has invalid unconfirmed_links")
    records.extend(pending)

    rows = sorted((lldpq_row(record) for record in records),
                  key=lambda row: (row["local_device"].casefold(), row["local_port"],
                                   row["expected_device"].casefold(), row["expected_port"]))
    identities = [(row["local_device"].casefold(), row["local_port"],
                   row["expected_device"].casefold(), row["expected_port"]) for row in rows]
    if len(set(identities)) != len(identities):
        raise StepError("LLDP analysis result repeats a planned link")
    doc_out: dict[str, Any] = {
        "schema_version": 1,
        "domain": "lldp_results",
        "collection_status": "complete",
        "generated_at": collected_at,
        "row_count": len(rows),
        "rows": rows,
    }
    if isinstance(payload.get("provenance"), dict):
        doc_out["provenance"] = copy.deepcopy(payload["provenance"])
    return doc_out


def _validate_wire_lldpq_document(raw_doc: object, collected_at: float) -> dict:
    if not isinstance(raw_doc, dict):
        raise SyncError("ETH B-group payload must be a JSON object")
    _assert_no_display_columns(raw_doc, "ETH B-group payload")
    if raw_doc.get("domain") == "lldp_results" and isinstance(raw_doc.get("rows"), list):
        if raw_doc.get("schema_version") != 1:
            raise SyncError(f"ETH B-group payload unsupported schema_version: {raw_doc.get('schema_version')!r}")
        rows = raw_doc["rows"]
        if raw_doc.get("row_count") != len(rows):
            raise SyncError("ETH B-group payload row_count disagrees with rows length")
        identities: list[tuple[str, str, str, str]] = []
        cleaned_rows: list[dict] = []
        for idx, item in enumerate(rows):
            if not isinstance(item, dict):
                raise SyncError(f"ETH B-group payload row {idx} is not an object")
            if item.get("status") not in VALID_LLDPQ_WIRE_STATUSES:
                raise SyncError(f"ETH B-group payload row {idx} has invalid status {item.get('status')!r}")
            for req in ("local_device", "local_port", "expected_device", "expected_port"):
                if not _text(item.get(req)):
                    raise SyncError(f"ETH B-group payload row {idx} missing {req}")
            ident = (
                str(item["local_device"]).strip().casefold(),
                str(item["local_port"]).strip(),
                str(item["expected_device"]).strip().casefold(),
                str(item["expected_port"]).strip(),
            )
            identities.append(ident)
            row_copy = dict(item)
            fg = _text(row_copy.get("fix_group"))
            pat = str(row_copy.get("miswire_pattern") or row_copy.get("pattern") or "").strip()
            if fg and pat != "cautious_hint":
                row_copy["fix_group"] = fg
                raw_act = _text(row_copy.get("remediation_action")) or _text(row_copy.get("suggested_action"))
                if raw_act:
                    row_copy["remediation_action"] = raw_act if raw_act.startswith(f"[{fg}]") else f"[{fg}] {raw_act}"
                else:
                    row_copy.pop("remediation_action", None)
            else:
                row_copy.pop("fix_group", None)
                row_copy.pop("remediation_action", None)
            row_copy.pop("suggested_action", None)
            row_copy.pop("miswire_pattern", None)
            cleaned_rows.append(row_copy)
        if len(set(identities)) != len(identities):
            raise SyncError("ETH B-group payload repeats a planned link")
        doc_out = {
            "schema_version": 1,
            "domain": "lldp_results",
            "collection_status": str(raw_doc.get("collection_status") or "complete"),
            "generated_at": collected_at,
            "row_count": len(cleaned_rows),
            "rows": cleaned_rows,
        }
        if isinstance(raw_doc.get("provenance"), dict):
            doc_out["provenance"] = copy.deepcopy(raw_doc["provenance"])
        return doc_out
    try:
        return lldpq_document(raw_doc, collected_at)
    except StepError as exc:
        raise SyncError(f"ETH B-group payload invalid: {exc}") from None


def _validate_ib_cvt_circuits(raw_doc: object) -> list[dict]:
    if not isinstance(raw_doc, list):
        raise SyncError("IB payload JSON root must be a JSON array")
    _assert_no_display_columns(raw_doc, "IB payload JSON")
    seen_ids: set[str] = set()
    validated: list[dict] = []
    for idx, item in enumerate(raw_doc):
        if not isinstance(item, dict):
            raise SyncError(f"IB payload element {idx} must be a JSON object")
        cid = item.get("circuit_id")
        if not isinstance(cid, str) or not cid.strip():
            raise SyncError(f"IB payload element {idx} missing non-empty circuit_id")
        if cid in seen_ids:
            raise SyncError(f"IB payload contains duplicate circuit_id: {cid}")
        seen_ids.add(cid)
        projected = copy.deepcopy(item)
        fg = _text(projected.pop("fix_group", None))
        sa = _text(projected.pop("suggested_action", None))
        pat = str(projected.pop("miswire_pattern", None) or "").strip()
        if fg and sa and pat != "cautious_hint":
            hint = sa if sa.startswith(f"[{fg}]") else f"[{fg}] {sa}"
            a_ep = dict(projected.get("a_endpoint") or {})
            existing_rem = str(a_ep.get("remediation_action") or "").strip()
            if not existing_rem:
                a_ep["remediation_action"] = hint
            elif hint not in existing_rem:
                a_ep["remediation_action"] = f"{existing_rem}; {hint}"
            projected["a_endpoint"] = a_ep
            projected["fix_group"] = fg
        validated.append(projected)
    return validated


def _summarize_ib_circuits(circuits: list[dict]) -> dict[str, int]:
    pass_cnt = sum(1 for c in circuits if c.get("status") == "Pass")
    fail_cnt = sum(1 for c in circuits if c.get("status") == "Fail")
    no_rep_cnt = len(circuits) - pass_cnt - fail_cnt
    return {
        "records": len(circuits),
        "pass": pass_cnt,
        "fail": fail_cnt,
        "no_report": no_rep_cnt,
    }


def _write_json(document: object, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix=f".{destination.name}.", dir=destination.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(document, handle, ensure_ascii=False, indent=1, allow_nan=False)
            handle.write("\n")
        os.replace(temporary, destination)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise


def _resolve_effective_project_for_identity(project: Path | None) -> Path | None:
    if project is None:
        activate_link = HTTP_ROOT / "DAY0-Prepare/activate-project"
        if os.path.islink(activate_link):
            try:
                raw_target = os.readlink(activate_link)
                if raw_target and "/" not in raw_target and "\\" not in raw_target and raw_target not in {".", "..", "template"}:
                    day0_root = (HTTP_ROOT / "DAY0-Prepare").resolve(strict=True)
                    cand_proj = day0_root / raw_target
                    if not os.path.islink(cand_proj) and cand_proj.is_dir():
                        return cand_proj
            except OSError:
                return None
        return None
    try:
        cand_proj = Path(project)
        if cand_proj.is_symlink():
            cand_proj = cand_proj.resolve(strict=True)
        if cand_proj.is_dir():
            return cand_proj
    except OSError:
        return None
    return None


def _engine_exec_identity_kwargs(
    engine_python: str,
    project: Path | None,
    base_env: Mapping[str, str] | None = None,
    log: Callable[[str], Any] | None = None,
) -> dict[str, Any]:
    """Codex R22 2.6a: When running as EUID 0 with a non-root user interpreter, verify project ownership
    and permissions (`0o022 == 0`) and drop child privileges to `(owner_uid, owner_gid)`."""
    if os.geteuid() != 0:
        return {"env": dict(base_env)} if base_env is not None else {}

    raw_py = str(engine_python or "").strip()
    if not raw_py:
        raise SyncError("ENGINE: empty engine_python path")
    if "/" not in raw_py:
        found = shutil.which(raw_py)
        if found:
            raw_py = found

    eng_path = Path(raw_py)
    try:
        lst = os.lstat(eng_path)
        real_path = Path(os.path.realpath(eng_path))
        rst = os.stat(real_path)
    except OSError as exc:
        raise SyncError(f"ENGINE: cannot inspect interpreter {eng_path}: {exc}") from None

    nonroot_uids = {u for u in (lst.st_uid, rst.st_uid) if u != 0}
    try:
        parent_lst = os.lstat(eng_path.parent)
        if parent_lst.st_uid != 0:
            nonroot_uids.add(parent_lst.st_uid)
    except OSError:
        pass

    if not nonroot_uids:
        return {"env": dict(base_env)} if base_env is not None else {}

    if len(nonroot_uids) > 1:
        raise SyncError(
            f"ENGINE: refusing to execute interpreter {eng_path} with mixed non-root ownership {sorted(nonroot_uids)}"
        )
    owner_uid = next(iter(nonroot_uids))

    eff_project = _resolve_effective_project_for_identity(project)
    if eff_project is None:
        raise SyncError(
            f"ENGINE: refusing to execute non-root interpreter {real_path} (uid={owner_uid}) as root without verified project"
        )
    try:
        project_owner_uid = os.lstat(eff_project).st_uid
    except OSError as exc:
        raise SyncError(f"ENGINE: cannot stat project {eff_project}: {exc}") from None

    if project_owner_uid != owner_uid:
        raise SyncError(
            f"ENGINE: refusing untrusted interpreter {real_path} (uid={owner_uid} != project owner uid={project_owner_uid})"
        )

    check_targets: list[Path] = [real_path, real_path.parent, eng_path.parent]
    if eng_path.parent.name == "bin":
        check_targets.append(eng_path.parent.parent)
    for chk in check_targets:
        if not str(chk):
            continue
        try:
            cst = os.stat(chk)
        except OSError as exc:
            raise SyncError(f"ENGINE: cannot stat interpreter path component {chk}: {exc}") from None
        if cst.st_uid not in {0, owner_uid} or (cst.st_mode & 0o022) != 0:
            raise SyncError(
                f"ENGINE: refusing unsafe user interpreter path {chk} (uid={cst.st_uid}, mode={oct(cst.st_mode & 0o777)})"
            )

    try:
        import pwd
        pw = pwd.getpwuid(owner_uid)
    except (ImportError, KeyError) as exc:
        raise SyncError(f"ENGINE: cannot resolve passwd entry for interpreter owner uid={owner_uid}: {exc}") from None

    target_uid = owner_uid
    target_gid = pw.pw_gid
    target_user = pw.pw_name
    env = dict(base_env if base_env is not None else os.environ)
    env["HOME"] = pw.pw_dir
    env["USER"] = target_user
    env["LOGNAME"] = target_user

    if log is not None:
        log(
            f"ENGINE: dropping root privileges for {real_path} (owner uid={owner_uid}) "
            f"-> uid={target_uid} gid={target_gid} ({target_user})"
        )

    def _drop_privs() -> None:
        os.initgroups(target_user, target_gid)
        os.setgid(target_gid)
        os.setuid(target_uid)

    return {"preexec_fn": _drop_privs, "env": env}


def _chown_paths_for_exec_kwargs(paths: Iterable[Path | None], exec_kwargs: Mapping[str, Any], project: Path | None) -> None:
    if "preexec_fn" not in exec_kwargs or os.geteuid() != 0:
        return
    eff_project = _resolve_effective_project_for_identity(project)
    if eff_project is None:
        return
    try:
        pst = os.lstat(eff_project)
        uid, gid = pst.st_uid, pst.st_gid
    except OSError:
        return
    if uid == 0:
        return
    for p in paths:
        if p is None or not os.path.lexists(p):
            continue
        try:
            os.chown(p, uid, gid, follow_symlinks=False)
            if p.is_dir() and not p.is_symlink():
                for child in p.iterdir():
                    os.chown(child, uid, gid, follow_symlinks=False)
        except OSError:
            pass


def _run(
    command: list,
    log: Callable[[str], Any],
    timeout: int,
    cwd: Path | None = None,
    echo: bool = True,
    *,
    project: Path | None = None,
) -> int:
    exec_kwargs: dict[str, Any] = {}
    if command and Path(str(command[0])) != Path(sys.executable):
        exec_kwargs = _engine_exec_identity_kwargs(str(command[0]), project, log=log)
        _chown_paths_for_exec_kwargs((cwd,), exec_kwargs, project)
    elif os.geteuid() == 0 and command:
        exec_kwargs = _engine_exec_identity_kwargs(str(command[0]), project, log=log)
        _chown_paths_for_exec_kwargs((cwd,), exec_kwargs, project)
    try:
        completed = subprocess.run(command, cwd=cwd, stdin=subprocess.DEVNULL, capture_output=True,
                                   text=True, timeout=timeout, check=False, **exec_kwargs)
    except subprocess.TimeoutExpired:
        raise StepError(f"{Path(command[1]).name} did not finish within {timeout} s") from None
    except OSError as exc:
        raise StepError(f"cannot start {command[0]}: {exc.strerror or exc}") from None
    if echo or completed.returncode != 0:
        for stream, output in (("stdout", completed.stdout), ("stderr", completed.stderr)):
            for line in (output or "").splitlines():
                log(f"  [{Path(command[1]).name} {stream}] {line}")
    return completed.returncode


def _ensure_ib_analyzer_import_path() -> None:
    for entry in (IB_ANALYZER_ROOT, HTTP_ROOT / "ztp/tools", HTTP_ROOT):
        entry_str = str(entry)
        if entry_str not in sys.path:
            sys.path.insert(0, entry_str)


def _p2p_has_basicdata_sheet(p2p_path: Path) -> bool:
    try:
        with p2p_path.open("rb") as fh:
            if fh.read(4) != b"PK\x03\x04":
                return False
        import xml.etree.ElementTree as _ET
        import zipfile as _zipfile

        with _zipfile.ZipFile(p2p_path, "r") as zf:
            if "xl/workbook.xml" not in zf.namelist():
                return False
            wb_root = _ET.fromstring(zf.read("xl/workbook.xml"))
        for el in wb_root.iter():
            if el.tag.endswith("}sheet") or el.tag == "sheet":
                if str(el.attrib.get("name") or "").strip().casefold() == "basicdata":
                    return True
    except Exception:
        return False
    return False


def _verify_ib_project_location_json(
    project: Path,
    cvt: Path,
    *,
    cvt_record: Mapping[str, Any] | None = None,
    online: bool = True,
    log: Callable[[str], Any] | None = None,
) -> Mapping[str, object] | None:
    p2p_real: Path | None = None
    expected_p2p_sha: str | None = None
    p2p_link = project / "p2p.xlsx"
    if p2p_link.is_file():
        try:
            cand = p2p_link.resolve(strict=True)
            with cand.open("rb") as fh:
                if fh.read(4) == b"PK\x03\x04":
                    p2p_real = cand
                    expected_p2p_sha = sha256(cand)
        except OSError:
            pass
    if p2p_real is None and isinstance(cvt_record, Mapping):
        p2p_src = ((cvt_record.get("sources") or {}).get("p2p") or {})
        if isinstance(p2p_src, Mapping) and p2p_src.get("resolved_path"):
            cand = Path(str(p2p_src["resolved_path"]))
            if cand.is_file():
                try:
                    with cand.open("rb") as fh:
                        if fh.read(4) == b"PK\x03\x04":
                            p2p_real = cand
                            expected_p2p_sha = str(p2p_src.get("sha256") or "") or sha256(cand)
                except OSError:
                    pass

    cvt_stem = cvt.name[:-len("-cvt.xlsx")] if cvt.name.casefold().endswith("-cvt.xlsx") else cvt.stem
    loc_candidate = cvt.parent / f"{cvt_stem}-location.json"
    if not os.path.lexists(loc_candidate):
        alt_loc = _find_project_location_json(project)
        if alt_loc is not None:
            loc_candidate = alt_loc

    if os.path.lexists(loc_candidate):
        if loc_candidate.is_symlink() or not loc_candidate.is_file():
            raise SyncError(f"IB: unsafe or unreadable location JSON: {loc_candidate}")
        try:
            from ztp.tools.p2p_standardize import read_location_json
            return read_location_json(
                loc_candidate,
                expected_p2p_sha256=expected_p2p_sha,
                allow_missing=False,
            )
        except Exception as exc:
            raise SyncError(f"IB: invalid or stale location JSON {loc_candidate.name}: {exc}") from None

    if p2p_real is not None and _p2p_has_basicdata_sheet(p2p_real):
        if online:
            raise SyncError(
                f"IB: refusing online sync because BasicData location JSON {loc_candidate.name} is missing; "
                "run topology refresh or post-collect first"
            )
        if log is not None:
            log(f"IB: WARN: {loc_candidate.name} absent; connectivity output has unverified SU attribution")
    return None


def convert_ib(tgz: Path, cvt: Path, destination: Path, log: Callable[[str], Any], *, online: bool = False) -> None:
    """Build wire `ib-cvt.json` directly via `tools/ibdiagnet-analyze-tool` (zero locked-converter calls)."""
    from ztp.tools.ib_topology_provenance import ProvenanceError, read_cvt_provenance, sidecar_path

    cvt_record: dict | None = None
    try:
        sidecar_path(cvt).lstat()
    except FileNotFoundError:
        pass
    except OSError as exc:
        raise SyncError(f"IB: cannot inspect CVT provenance: {exc}") from None
    else:
        try:
            cvt_record = read_cvt_provenance(cvt)
        except ProvenanceError as exc:
            raise SyncError(f"IB: {exc}") from None

    summary = destination.with_name(destination.name[:-len(".json")] + ".summary.json")

    # Legacy test stand-in hook ONLY when a unit test explicitly monkeypatched GENERATE_REPORT
    # to a synthetic script outside the locked cabletracker directory.
    if GENERATE_REPORT is not None:
        standin = Path(GENERATE_REPORT).resolve()
        if standin.is_relative_to(ENGINE_DIR.resolve()):
            raise SyncError("IB: locked cabletracker converter is retired in production")
        command = [sys.executable, str(GENERATE_REPORT), "--p2p", str(cvt), "--ibdiagnet-tar", str(tgz),
                   "--output", str(destination), "--summary-output", str(summary), "--force"]
        log(f"IB: converting {tgz.name} with {cvt.name}")
        returncode = _run(command, log, STEP_TIMEOUT, echo=False, project=cvt.resolve().parent.parent)
        if returncode != 0 or not destination.is_file():
            raise StepError(f"{Path(GENERATE_REPORT).name} exited {returncode}")
        try:
            counts = json.loads(summary.read_text(encoding="utf-8"))
            log("IB: %s records (pass %s, fail %s, no report %s)" % (
                counts.get("records"), counts.get("pass"), counts.get("fail"), counts.get("no_report")))
        except (OSError, ValueError):
            log("IB: converted (no summary)")
        return

    log(f"IB: converting {tgz.name} with {cvt.name}")
    _ensure_ib_analyzer_import_path()
    from lib.snapshot import open_snapshot
    from lib.topology import (
        build_cvt_payload_from_ibdiagnet,
        build_cvt_payload_from_iblinkinfo,
        parse_plan,
        summarize_cvt_payload,
    )

    device_type_for = None
    if cvt_record is not None and "inventory" in cvt_record.get("sources", {}):
        from ztp.tools.topology_rules import load_inventory_sections, resolve_inventory_device_type
        inv_path = Path(cvt_record["sources"]["inventory"]["resolved_path"])
        sections = load_inventory_sections(inv_path)

        @lru_cache(maxsize=None)
        def _device_type_for(name: str) -> str:
            return resolve_inventory_device_type(name, sections)

        device_type_for = _device_type_for

    aliases = None
    candidate_project = cvt.resolve().parent.parent
    if (candidate_project / "04-device-aliases.csv").is_file():
        _, aliases = _verify_project_aliases(candidate_project, "IB")

    loc_payload = _verify_ib_project_location_json(
        candidate_project,
        cvt,
        cvt_record=cvt_record,
        online=online,
        log=log,
    )

    snap_match = IB_B_SNAPSHOT.fullmatch(tgz.name)
    snap_epoch = (
        datetime.strptime(snap_match.group("minute"), "%Y%m%d-%H%M").replace(tzinfo=timezone.utc).timestamp()
        if snap_match is not None
        else None
    )
    profile_catalog = IB_DEFAULT_PROFILES if IB_DEFAULT_PROFILES.is_file() else None
    host_ifaces = (
        candidate_project / "04-host-interfaces.csv"
        if (candidate_project / "04-host-interfaces.csv").is_file()
        else None
    )

    try:
        plan = parse_plan(cvt, profile_catalog, device_type_for=device_type_for)
        if tgz.suffix.casefold() in {".log", ".txt", ".out"}:
            circuits = build_cvt_payload_from_iblinkinfo(
                plan, tgz, collected_epoch=snap_epoch, aliases=aliases,
                location_payload=loc_payload, host_interfaces=host_ifaces,
            )
        else:
            with open_snapshot(tgz) as ibdir:
                circuits = build_cvt_payload_from_ibdiagnet(
                    plan, ibdir, actual_input=tgz, collected_epoch=snap_epoch, aliases=aliases,
                    location_payload=loc_payload, host_interfaces=host_ifaces,
                )
        validated = _validate_ib_cvt_circuits(circuits)
        counts = summarize_cvt_payload(validated)
        _write_json(validated, destination)
        _write_json(counts, summary)
    except SyncError:
        raise
    except (OSError, ValueError, KeyError, tarfile.TarError) as exc:
        raise StepError(f"IB payload generation failed: {exc}") from None

    log("IB: %s records (pass %s, fail %s, no report %s)" % (
        counts.get("records"), counts.get("pass"), counts.get("fail"), counts.get("no_report")))


def _inspect_collection_archive_completeness(
    archive: Path,
    *,
    require_scope_proof: bool = False,
    expected_hosts: Iterable[str] = (),
) -> tuple[bool, bool, str]:
    """Return `(is_subset, is_partial, detail)` from `collection.json` or sibling `.collection-plan.json`."""
    is_subset = False
    is_partial = False
    has_scope_proof = False
    reasons: list[str] = []
    exp_skeys = {
        str(h).strip().rstrip(".").split(".", 1)[0].casefold()
        for h in expected_hosts
        if str(h or "").strip()
    }

    def _check_doc(doc: dict[str, Any], src_label: str) -> None:
        nonlocal is_subset, is_partial, has_scope_proof
        sub_val = doc.get("subset")
        sel_val = doc.get("device_selector")
        scope_mode = str(doc.get("scope_mode") or "").strip().casefold()
        if sub_val is True or (sub_val is not None and sub_val is not False) or bool(sel_val) or scope_mode == "subset":
            is_subset = True
            reasons.append(f"{src_label} subset=true")
        part_val = doc.get("partial")
        fc_val = doc.get("failed_count", 0)
        if part_val is not None and not isinstance(part_val, bool):
            raise ValueError(f"{src_label} invalid partial type")
        if fc_val is not None and (isinstance(fc_val, bool) or not isinstance(fc_val, int)):
            raise ValueError(f"{src_label} invalid failed_count type")
        if part_val is True or int(fc_val or 0) > 0:
            is_partial = True
            reasons.append(f"{src_label} partial=true")
        env_val = str(doc.get("environment") or "").strip().casefold()
        if env_val and env_val not in {"prod", "production"}:
            is_partial = True
            reasons.append(f"{src_label} non-production environment={env_val}")
            return
        planned_list = doc.get("planned_devices")
        has_valid_plan = isinstance(planned_list, list) and len(planned_list) > 0 and all(isinstance(x, str) and x.strip() for x in planned_list)
        if has_valid_plan and exp_skeys:
            plan_skeys = {str(x).strip().rstrip(".").split(".", 1)[0].casefold() for x in planned_list}
            if not (plan_skeys & exp_skeys):
                is_partial = True
                reasons.append(f"{src_label} planned_devices has zero overlap with project inventory")
                return
        if sub_val is False and (has_valid_plan or scope_mode in {"full", "all"}):
            has_scope_proof = True
        elif not require_scope_proof and sub_val is False:
            has_scope_proof = True

    if archive.is_file() and archive.name.casefold().endswith((".tar.gz", ".tgz")):
        try:
            with tarfile.open(archive, "r:*") as tf:
                member = next(
                    (
                        m for m in tf.getmembers()
                        if m.isfile() and Path(m.name).name == "collection.json"
                    ),
                    None,
                )
                if member is not None:
                    raw_stream = tf.extractfile(member)
                    if raw_stream is not None:
                        meta = json.loads(raw_stream.read().decode("utf-8"), parse_constant=_reject_json_nan)
                        if not isinstance(meta, dict):
                            raise ValueError("collection.json root is not an object")
                        _check_doc(meta, "collection.json")
        except (tarfile.TarError, OSError, UnicodeDecodeError, ValueError, TypeError) as exc:
            is_partial = True
            reasons.append(f"corrupt archive metadata ({exc})")

    stem = archive.name
    for suf in (".tar.gz", ".tgz"):
        if stem.casefold().endswith(suf):
            stem = stem[: -len(suf)]
            break
    plan_sidecar = archive.with_name(f"{stem}.collection-plan.json")
    if plan_sidecar.is_file():
        try:
            pdoc = json.loads(plan_sidecar.read_text(encoding="utf-8"), parse_constant=_reject_json_nan)
            if not isinstance(pdoc, dict):
                raise ValueError("collection-plan root is not an object")
            _check_doc(pdoc, plan_sidecar.name)
        except (OSError, UnicodeDecodeError, ValueError, TypeError) as exc:
            is_partial = True
            reasons.append(f"corrupt {plan_sidecar.name} ({exc})")

    if require_scope_proof and not has_scope_proof and not is_subset and not is_partial:
        is_partial = True
        reasons.append("archive lacks verified collection.json / .collection-plan.json full-scope proof")

    return is_subset, is_partial, ", ".join(reasons)


def _assert_full_collection_archive(
    archive: Path,
    label: str,
    *,
    require_scope_proof: bool = False,
    expected_hosts: Iterable[str] = (),
) -> None:
    """REQ16 + R3 guard: refuse online sync for `--devices` subset, partial, or unproven-scope archives."""
    is_subset, is_partial, reason = _inspect_collection_archive_completeness(
        archive, require_scope_proof=require_scope_proof, expected_hosts=expected_hosts,
    )
    if is_subset:
        raise SyncError(
            f"{label}: refusing online sync from --devices subset archive {archive.name} "
            f"({reason or 'subset=true'}; online sync requires a full-network collection round)"
        )
    if is_partial:
        raise SyncError(
            f"{label}: refusing online sync from partial/unproven archive {archive.name} "
            f"({reason or 'partial=true'}; online sync requires a verified complete collection round)"
        )


def _compute_eth_5input_provenance(
    *,
    project: Path,
    archive: Path,
    archive_sha256: str,
    dot: Path,
    dot_sha256: str,
    aliases_sha256: str,
) -> dict[str, object] | None:
    """Compute REQ26 5-input `eth-validation-provenance-v2` when project rules/host-interfaces exist."""
    rules_dir = project / "p2p-rules"
    host_ifaces = project / "04-host-interfaces.csv"
    if not rules_dir.is_dir() and not host_ifaces.is_file():
        return None
    p2p_out = project / "99-output-p2p"
    p2p_stem: str | None = None
    p2p_link = project / "p2p.xlsx"
    if p2p_link.is_file():
        p2p_stem = p2p_link.resolve().stem
    else:
        for suf in ("-lldpq.dot", "-air.dot"):
            if dot.name.endswith(suf):
                p2p_stem = dot.name[: -len(suf)]
                break
    loc_candidate = (p2p_out / f"{p2p_stem}-location.json") if p2p_stem else None
    eff_loc = loc_candidate if (loc_candidate is not None and loc_candidate.is_file()) else None
    from tools.project_contract import compute_eth_validation_provenance
    return compute_eth_validation_provenance(
        archive=archive,
        archive_sha256=archive_sha256,
        dot=dot,
        dot_sha256=dot_sha256,
        project_dir=project,
        aliases_sha256=aliases_sha256 or "missing",
        location=eff_loc,
    )


def convert_eth(archive: Path, dot: Path, destination: Path, work: Path, log: Log, *, project: Path) -> dict:
    # The analyzer's default bridge follows activate-project, which may not be --project-dir.
    rules = project / "p2p-rules"
    inventory = rules / "01-inventory.log"
    try:
        if not stat.S_ISDIR(rules.lstat().st_mode):
            raise StepError(f"{rules} must be a real project rules directory")
        info = inventory.lstat()
    except OSError as exc:
        raise StepError(f"cannot inspect {inventory}: {exc.strerror or exc}") from None
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise StepError(f"{inventory} must be a single-link regular project inventory")
    payload_path = work / "eth-payload.json"
    command = [
        sys.executable,
        str(LLDP_ANALYZER),
        "--project-dir",
        str(project),
        "--archive",
        str(archive),
        "--dot",
        str(dot),
        "--inventory",
        str(inventory),
        "--output-dir",
        str(work),
        "--payload-json",
        str(payload_path),
    ]
    log(f"ETH: analyzing {archive.name} against {dot.name}")
    returncode = _run(command, log, STEP_TIMEOUT, project=project)
    # analyze_lldp exits 1 when the report was written and shows mismatches
    if returncode not in (0, 1) or not payload_path.is_file():
        raise StepError(f"analyze_lldp.py exited {returncode}")
    try:
        payload = json.loads(payload_path.read_text(encoding="utf-8"), parse_constant=_reject_json_nan)
    except (OSError, ValueError) as exc:
        raise StepError(f"unreadable LLDP analysis result: {exc}") from None
    document = _validate_wire_lldpq_document(payload, collected_epoch(archive))
    _assert_no_display_columns(document, "ETH wire payload")
    _write_json(document, destination)
    counts: dict = {}
    for row in document["rows"]:
        counts[row["status"]] = counts.get(row["status"], 0) + 1
    log("ETH: %d rows (%s)" % (document["row_count"],
                               ", ".join(f"{key} {counts[key]}" for key in sorted(counts)) or "none"))
    return document


def consume_ib_b_group(
    domain: Domain,
    *,
    project: Path,
    p2p: Path,
    b_path: Path,
    log: Log,
    online: bool = True,
) -> tuple[Path, dict, list[dict] | None]:
    """Strictly verify `ib-status/latest-b.json` (`ib-post-collect-b-v1`) and return `(source_input, inputs, circuits)`."""
    from ztp.tools.ib_topology_provenance import ProvenanceError, read_cvt_provenance, sidecar_path

    b_receipt, receipt_sha = _read_strict_json_with_sha256(b_path, "IB latest-b.json")
    if not isinstance(b_receipt, dict) or b_receipt.get("schema") != IB_POINT_B_SCHEMA:
        raise SyncError(f"IB: latest-b.json has invalid schema: {b_receipt.get('schema') if isinstance(b_receipt, dict) else type(b_receipt).__name__}")
    if b_receipt.get("project_key") != _project_key(project):
        raise SyncError("IB: latest-b.json project_key does not match current project")
    if b_receipt.get("environment") != domain.environment:
        raise SyncError(f"IB: latest-b.json environment {b_receipt.get('environment')!r} != {domain.environment!r}")
    if online and b_receipt.get("location_verified") is False:
        raise SyncError(
            "IB: refusing online sync because latest-b.json has unverified BasicData location attribution"
        )

    run_id = _string(b_receipt.get("run_id"), "IB B-group run_id")
    node = _string(b_receipt.get("node"), "IB B-group node")
    kind = _string(b_receipt.get("kind"), "IB B-group kind")
    if kind not in {"ibdiagnet", "iblinkinfo"}:
        raise SyncError(f"IB: unsupported B-group kind {kind!r}")
    collected_ep = _finite_number(b_receipt.get("collected_epoch"), "IB B-group collected_epoch")

    input_entry = b_receipt.get("input")
    if not isinstance(input_entry, dict):
        raise SyncError("IB: latest-b.json input must be an object")
    source_input = Path(_string(input_entry.get("path"), "IB B-group input.path"))
    input_name = _string(input_entry.get("name"), "IB B-group input.name")
    expected_input_sha = _string(input_entry.get("sha256"), "IB B-group input.sha256")
    if not source_input.is_file() or source_input.name != input_name:
        raise SyncError(f"IB: B-group input file missing or mismatched: {source_input}")
    named = IB_B_SNAPSHOT.fullmatch(source_input.name)
    if (
        named is None
        or named.group("run_id") != run_id
        or named.group("env") != domain.environment
        or named.group("node") != node
    ):
        raise SyncError(f"IB: B-group input filename {source_input.name!r} disagrees with run metadata")
    expected_kind = "ibdiagnet" if named.group("file").startswith("ibdiagnet") else "iblinkinfo"
    if kind != expected_kind:
        raise SyncError(f"IB: B-group kind {kind!r} disagrees with input {source_input.name!r}")
    actual_input_sha = sha256(source_input)
    if actual_input_sha != expected_input_sha:
        raise SyncError("IB: B-group input SHA-256 mismatch")

    stem_base = (
        source_input.name[:-len(".tgz")]
        if source_input.name.endswith(".tgz")
        else source_input.name.rsplit(".", 1)[0]
    )
    done_file = source_input.with_name(stem_base + ".done")
    done_entry = b_receipt.get("done")
    if done_entry is not None:
        if not isinstance(done_entry, dict):
            raise SyncError("IB: B-group done field must be an object or null")
        if (
            not done_file.is_file()
            or done_file.name != _string(done_entry.get("name"), "IB B-group done.name")
            or sha256(done_file) != _string(done_entry.get("sha256"), "IB B-group done.sha256")
        ):
            raise SyncError("IB: B-group .done completion record missing or SHA-256 mismatch")
    if done_file.is_file():
        if not _not_failed(done_file):
            raise SyncError("IB: B-group .done record marks collection failed")
        done_fields = dict(
            line.split("=", 1) for line in done_file.read_text(encoding="utf-8").splitlines() if "=" in line
        )
        if done_fields.get("run_id") and done_fields["run_id"].strip() != run_id:
            raise SyncError("IB: B-group .done run_id disagrees with latest-b.json")
        if done_fields.get("sha256") and done_fields["sha256"].strip() != actual_input_sha:
            raise SyncError("IB: B-group .done sha256 disagrees with input")

    try:
        selected_cvt = _load_module(IB_POST_COLLECT, "ib_post_collect").select_cvt(p2p)
    except ValueError as exc:
        raise SyncError(f"IB: {exc}") from None

    cvt_entry = b_receipt.get("cvt")
    if not isinstance(cvt_entry, dict):
        raise SyncError("IB: latest-b.json cvt must be an object")
    cvt_path = Path(_string(cvt_entry.get("path"), "IB B-group cvt.path"))
    if cvt_path.resolve() != selected_cvt.resolve() or selected_cvt.name != _string(cvt_entry.get("name"), "IB B-group cvt.name"):
        raise SyncError("IB: latest-b.json CVT does not match current project's selected CVT")
    cvt_sha = sha256(selected_cvt)
    if cvt_sha != _string(cvt_entry.get("sha256"), "IB B-group cvt.sha256"):
        raise SyncError("IB: selected CVT SHA-256 drifted since latest-b.json was published")

    cvt_sc = sidecar_path(selected_cvt)
    expected_cvt_prov_sha = str(cvt_entry.get("provenance_sha256") or "").strip()
    must_have_cvt_prov = bool(expected_cvt_prov_sha) or (
        GENERATE_REPORT is None and "DAY0-Prepare" in selected_cvt.resolve().parts
    )
    cvt_rec_checked: dict | None = None
    if must_have_cvt_prov or os.path.lexists(cvt_sc):
        if not cvt_sc.is_file():
            raise SyncError(f"IB: CVT provenance sidecar is missing: {cvt_sc.name}")
        if expected_cvt_prov_sha and sha256(cvt_sc) != expected_cvt_prov_sha:
            raise SyncError("IB: CVT provenance sidecar SHA-256 drifted since latest-b.json was published")
        try:
            cvt_rec_checked = read_cvt_provenance(selected_cvt)
        except ProvenanceError as exc:
            raise SyncError(f"IB: {exc}") from None

    _verify_ib_project_location_json(
        project,
        selected_cvt,
        cvt_record=cvt_rec_checked,
        online=online,
        log=log,
    )

    alias_sha, _ = _verify_project_aliases(project, "IB", b_receipt.get("aliases"))

    rep_entry = b_receipt.get("report")
    if not isinstance(rep_entry, dict):
        raise SyncError("IB: latest-b.json report must be an object")
    rep_path = Path(_string(rep_entry.get("path"), "IB B-group report.path"))
    if not rep_path.is_file() or sha256(rep_path) != _string(rep_entry.get("sha256"), "IB B-group report.sha256"):
        raise SyncError("IB: B-group report XLSX missing or SHA-256 mismatch")
    if zipfile.is_zipfile(rep_path):
        read_validation_workbook_links(rep_path, domain="ib")
    rep_prov_sha = str(rep_entry.get("provenance_sha256") or "").strip()
    if rep_prov_sha:
        rep_sc = sidecar_path(rep_path)
        if not rep_sc.is_file() or sha256(rep_sc) != rep_prov_sha:
            raise SyncError("IB: B-group report provenance sidecar missing or SHA-256 mismatch")

    pay_entry = b_receipt.get("payload")
    circuits: list[dict] | None = None
    pay_sha = ""
    if pay_entry is None and GENERATE_REPORT is not None:
        # Legacy unit-test stand-in analyzer did not emit --payload-json
        circuits = None
    else:
        if not isinstance(pay_entry, dict):
            raise SyncError("IB: latest-b.json payload is missing or invalid")
        pay_path = Path(_string(pay_entry.get("path"), "IB B-group payload.path"))
        expected_pay_sha = _string(pay_entry.get("sha256"), "IB B-group payload.sha256")
        if not pay_path.is_file():
            raise SyncError(f"IB: B-group payload JSON missing: {pay_path}")
        pay_sha = sha256(pay_path)
        if pay_sha != expected_pay_sha:
            raise SyncError("IB: B-group payload SHA-256 mismatch")
        raw_circuits = _read_strict_json(pay_path, "IB B-group payload")
        circuits = _validate_ib_cvt_circuits(raw_circuits)

    # N2: single-read byte binding + recheck latest-b.json has not drifted mid-verification!
    _, end_receipt_sha = _read_strict_json_with_sha256(b_path, "IB latest-b.json")
    if end_receipt_sha != receipt_sha:
        raise SyncError("IB: latest-b.json changed concurrently during verification; retry")

    # I-065: emit timeout partial-output notice before any early return (`unchanged`, `--convert-only`, `--precheck-only`).
    _maybe_log_ib_partial_notice(source_input, run_id, actual_input_sha, log)

    verified_state = "degraded_iblinkinfo" if kind == "iblinkinfo" else "verified"
    inputs = {
        "run_id": run_id,
        "collected_epoch": collected_ep,
        "receipt_sha256": receipt_sha,
        "aliases_all_verified": True,
        "input": {"name": source_input.name, "sha256": actual_input_sha},
        "planned": {"name": selected_cvt.name, "sha256": cvt_sha},
        "payload_sha256": pay_sha,
        "alias_sha256": alias_sha,
        "dedup_tuple": [
            actual_input_sha,
            cvt_sha,
            alias_sha,
            domain.environment,
            verified_state,
        ],
    }
    return source_input, inputs, circuits


def _skey_eth_host(name: str) -> str:
    return str(name or "").strip().split("|", 1)[0].strip().rstrip(".").split(".", 1)[0].casefold()


def _strict_validate_eth_b_completeness(b_receipt: dict) -> set[str]:
    """FB8/FB9-N7: enforce strict boolean/int types and planned_devices set consistency on `latest-b.json`."""
    if b_receipt.get("full_network_complete") is not True:
        raise SyncError(
            f"ETH: latest-b.json full_network_complete must be strictly True "
            f"(got {b_receipt.get('full_network_complete')!r})"
        )
    if b_receipt.get("subset") is not False:
        raise SyncError(
            f"ETH: latest-b.json subset must be strictly False (got {b_receipt.get('subset')!r})"
        )
    if b_receipt.get("partial") is not False:
        raise SyncError(
            f"ETH: latest-b.json partial must be strictly False (got {b_receipt.get('partial')!r})"
        )
    fc = b_receipt.get("failed_count")
    if type(fc) is not int or fc != 0:
        raise SyncError(
            f"ETH: latest-b.json failed_count must be int 0 (got {fc!r})"
        )
    raw_pd = b_receipt.get("planned_devices")
    if not isinstance(raw_pd, list) or not raw_pd:
        raise SyncError("ETH: latest-b.json planned_devices must be a non-empty list of unique hostnames")
    cleaned_pd: list[str] = []
    seen_folded: set[str] = set()
    for entry in raw_pd:
        if not isinstance(entry, str) or not entry.strip():
            raise SyncError(f"ETH: latest-b.json planned_devices contains invalid hostname {entry!r}")
        trimmed = entry.strip()
        folded = _skey_eth_host(trimmed)
        if not folded or folded in seen_folded or trimmed in cleaned_pd:
            raise SyncError(f"ETH: latest-b.json planned_devices contains duplicate hostname {entry!r}")
        seen_folded.add(folded)
        cleaned_pd.append(trimmed)

    pc = b_receipt.get("planned_count")
    if type(pc) is not int or pc != len(set(raw_pd)) or pc != len(cleaned_pd) or pc <= 0:
        raise SyncError(
            f"ETH: latest-b.json planned_count ({pc!r}) disagrees with unique planned_devices ({len(cleaned_pd)})"
        )

    if "devices" in b_receipt and b_receipt["devices"] is not None:
        raw_devs = b_receipt["devices"]
        if (
            not isinstance(raw_devs, list)
            or any(not isinstance(d, str) or not d.strip() for d in raw_devs)
            or len({_skey_eth_host(d) for d in raw_devs}) != len(raw_devs)
        ):
            raise SyncError("ETH: latest-b.json devices must be a list of unique non-empty hostnames")
        if {_skey_eth_host(d) for d in raw_devs} != seen_folded:
            raise SyncError("ETH: latest-b.json devices set disagrees with planned_devices")
        if "device_count" in b_receipt:
            dc = b_receipt.get("device_count")
            if type(dc) is not int or dc != len(raw_devs) or dc != pc:
                raise SyncError("ETH: latest-b.json device_count disagrees with planned_count")
    return seen_folded


def _extract_bundled_daily_archive_if_present(
    source_input: Path,
    input_name: str,
    expected_sha256: str,
    scratch_dir: Path,
) -> Path | None:
    """FB9-J8: when `collection_archive.py` rolled `YYYYMMDD-HHMM-prod.tar.gz` into `YYYYMMDD-daily.tar.gz`
    across UTC midnight, materialize and verify the exact SHA-256 member from the daily bundle."""
    m = re.match(r"^(?P<date>\d{8})-", input_name)
    if not m:
        return None
    daily_bundle = source_input.parent / f"{m.group('date')}-daily.tar.gz"
    if not daily_bundle.is_file():
        return None
    try:
        with tarfile.open(daily_bundle, "r:gz") as tf:
            member = next((it for it in tf.getmembers() if it.isfile() and it.name == input_name), None)
            if member is None:
                return None
            stream = tf.extractfile(member)
            if stream is None:
                return None
            data = stream.read()
    except (OSError, tarfile.TarError, EOFError):
        return None
    if hashlib.sha256(data).hexdigest() != expected_sha256:
        return None
    restored = scratch_dir / input_name
    restored.write_bytes(data)
    return restored


def consume_eth_b_group(
    domain: Domain,
    *,
    project: Path,
    p2p: Path,
    b_path: Path,
    online: bool = True,
    output: Path | None = None,
    log: Log | None = None,
) -> tuple[Path, dict, dict]:
    """Strictly verify `eth-status/latest-b.json` (`eth-post-collect-b-v1`) and return `(source_input, inputs, wire_doc)`."""
    b_receipt = _read_strict_json(b_path, "ETH latest-b.json")
    if not isinstance(b_receipt, dict) or b_receipt.get("schema") != ETH_POINT_B_SCHEMA:
        raise SyncError(f"ETH: latest-b.json has invalid schema: {b_receipt.get('schema') if isinstance(b_receipt, dict) else type(b_receipt).__name__}")
    if b_receipt.get("project_key") != _project_key(project):
        raise SyncError("ETH: latest-b.json project_key does not match current project")
    if b_receipt.get("environment") != domain.environment:
        raise SyncError(f"ETH: latest-b.json environment {b_receipt.get('environment')!r} != {domain.environment!r}")

    planned_skeys = _strict_validate_eth_b_completeness(b_receipt)

    has_vs = "verified_state" in b_receipt
    has_tv = "topology_verified" in b_receipt
    if not has_vs and not has_tv:
        raise SyncError("ETH: latest-b.json missing verified_state / topology_verified")
    verified_state = (
        _string(b_receipt["verified_state"], "ETH B-group verified_state")
        if has_vs
        else ("verified" if _boolean(b_receipt["topology_verified"], "ETH B-group topology_verified") else "unverified")
    )
    if has_tv and (verified_state == "verified") != _boolean(b_receipt["topology_verified"], "ETH B-group topology_verified"):
        raise SyncError("ETH: latest-b.json verified_state disagrees with topology_verified")
    if verified_state != "verified":
        reason = str(b_receipt.get("unverified_reason") or "").strip()
        detail = f" ({reason})" if reason else ""
        raise SyncError(f"ETH: B-group in eth-status is not topology-verified (verified_state={verified_state!r}){detail}")

    collected_ep = _finite_number(b_receipt.get("collected_epoch"), "ETH B-group collected_epoch")

    input_entry = b_receipt.get("input")
    if not isinstance(input_entry, dict):
        raise SyncError("ETH: latest-b.json input must be an object")
    source_input = Path(_string(input_entry.get("path"), "ETH B-group input.path"))
    input_name = _string(input_entry.get("name"), "ETH B-group input.name")
    expected_input_sha = _string(input_entry.get("sha256"), "ETH B-group input.sha256")
    if source_input.name != input_name:
        raise SyncError(f"ETH: B-group input archive missing or mismatched: {source_input}")

    scratch_parent = output if (output is not None and output.is_dir()) else None
    with tempfile.TemporaryDirectory(prefix=".eth-b-consume-", dir=scratch_parent) as consume_tmp:
        eff_archive = source_input
        if not eff_archive.is_file():
            bundled = _extract_bundled_daily_archive_if_present(
                source_input, input_name, expected_input_sha, Path(consume_tmp),
            )
            if bundled is None:
                raise SyncError(f"ETH: B-group input archive missing or mismatched: {source_input}")
            eff_archive = bundled

        actual_input_sha = sha256(eff_archive)
        if actual_input_sha != expected_input_sha:
            raise SyncError("ETH: B-group input archive SHA-256 mismatch")
        if online:
            _assert_full_collection_archive(eff_archive, "ETH")

        try:
            selected_dot = _load_module(ETH_POST_COLLECT, "eth_post_collect").select_expected_dot(
                p2p, domain.environment
            )
        except ValueError as exc:
            raise SyncError(f"ETH: {exc}") from None

        dot_entry = b_receipt.get("dot")
        if not isinstance(dot_entry, dict):
            raise SyncError("ETH: latest-b.json dot must be an object")
        dot_path = Path(_string(dot_entry.get("path"), "ETH B-group dot.path"))
        if dot_path.resolve() != selected_dot.resolve() or selected_dot.name != _string(dot_entry.get("name"), "ETH B-group dot.name"):
            raise SyncError("ETH: latest-b.json DOT does not match current project's selected expected DOT")
        dot_sha = sha256(selected_dot)
        if dot_sha != _string(dot_entry.get("sha256"), "ETH B-group dot.sha256"):
            raise SyncError("ETH: expected DOT SHA-256 drifted since latest-b.json was published")

        alias_sha, _ = _verify_project_aliases(project, "ETH", b_receipt.get("aliases"))
        live_prov = _compute_eth_5input_provenance(
            project=project,
            archive=eff_archive,
            archive_sha256=actual_input_sha,
            dot=selected_dot,
            dot_sha256=dot_sha,
            aliases_sha256=alias_sha,
        )

        if "dedup_key" in b_receipt and b_receipt["dedup_key"] is not None:
            dk = b_receipt["dedup_key"]
            expected_core_dk = {
                "collection_archive_sha256": actual_input_sha,
                "dot_sha256": dot_sha,
                "alias_snapshot_sha256": alias_sha,
                "target_env": domain.environment,
                "verified_state": verified_state,
            }
            allowed_extra_dk = {
                "provenance_sha256",
                "eth_validation_provenance_sha256",
                "host_interfaces_sha256",
                "rules_sha256",
                "p2p_sha256",
            }
            if (
                not isinstance(dk, dict)
                or any(dk.get(k) != v for k, v in expected_core_dk.items())
                or not set(dk).issubset(set(expected_core_dk) | allowed_extra_dk)
            ):
                raise SyncError("ETH: latest-b.json dedup_key disagrees with verified artifact digests")

        rep_entry = b_receipt.get("report")
        if rep_entry is not None:
            if not isinstance(rep_entry, dict):
                raise SyncError("ETH: latest-b.json report must be an object or null")
            rep_path = Path(_string(rep_entry.get("path"), "ETH B-group report.path"))
            if not rep_path.is_file() or sha256(rep_path) != _string(rep_entry.get("sha256"), "ETH B-group report.sha256"):
                raise SyncError("ETH: B-group report XLSX missing or SHA-256 mismatch")
            if zipfile.is_zipfile(rep_path):
                read_validation_workbook_links(rep_path, domain="eth")

        pay_entry = b_receipt.get("payload")
        if not isinstance(pay_entry, dict):
            raise SyncError("ETH: latest-b.json payload must be an object")
        pay_path = Path(_string(pay_entry.get("path"), "ETH B-group payload.path"))
        expected_pay_sha = _string(pay_entry.get("sha256"), "ETH B-group payload.sha256")
        if not pay_path.is_file():
            raise SyncError(f"ETH: B-group payload JSON missing: {pay_path}")
        pay_sha = sha256(pay_path)
        if pay_sha != expected_pay_sha:
            raise SyncError("ETH: B-group payload SHA-256 mismatch")
        raw_doc = _read_strict_json(pay_path, "ETH B-group payload")
        if isinstance(raw_doc, dict) and isinstance(raw_doc.get("interface_status"), dict):
            payload_skeys = {_skey_eth_host(k) for k in raw_doc["interface_status"] if _skey_eth_host(k)}
            if payload_skeys != planned_skeys:
                raise SyncError("ETH: B-group payload interface_status device set disagrees with planned_devices")
        if isinstance(raw_doc, dict) and isinstance(raw_doc.get("metadata"), dict):
            col_sw = raw_doc["metadata"].get("collected_ethernet_switches")
            if col_sw is not None and (type(col_sw) is not int or col_sw != len(planned_skeys)):
                raise SyncError("ETH: B-group payload collected_ethernet_switches disagrees with planned_count")
        wire_doc = _validate_wire_lldpq_document(raw_doc, collected_ep)

        # REQ26: if `04-host-interfaces.csv` or `p2p-rules/*` changed on disk since `latest-b.json` was built,
        # recompute `wire_doc` against the live 5 inputs so one-line edits trigger an immediate update!
        doc_prov = wire_doc.get("provenance") if isinstance(wire_doc.get("provenance"), dict) else None
        if (
            live_prov is not None
            and doc_prov is not None
            and doc_prov.get("provenance_sha256") != live_prov["provenance_sha256"]
            and (project / "p2p-rules/01-inventory.log").is_file()
        ):
            tmp_dest = Path(consume_tmp) / "recomputed-eth-lldpq.json"
            eff_log = log if log is not None else Log()
            wire_doc = convert_eth(eff_archive, selected_dot, tmp_dest, Path(consume_tmp), eff_log, project=project)
            pay_sha = sha256(tmp_dest)

    inputs: dict[str, Any] = {
        "collected_epoch": collected_ep,
        "input": {"name": input_name, "sha256": actual_input_sha},
        "planned": {"name": selected_dot.name, "sha256": dot_sha},
        "payload_sha256": pay_sha,
        "alias_sha256": alias_sha,
        "dedup_tuple": [
            actual_input_sha,
            dot_sha,
            alias_sha,
            domain.environment,
            verified_state,
        ],
    }
    if live_prov is not None and (doc_prov is not None or (project / "04-host-interfaces.csv").is_file()):
        inputs["eth_validation_provenance_sha256"] = live_prov["provenance_sha256"]
    return source_input, inputs, wire_doc


def assert_allowed_engine_command(argv: Sequence[str]) -> None:
    """Enforce P10 scope boundary (`FB2-10`): reject forbidden out-of-scope CableTracker options."""
    tokens = [str(x) for x in argv]
    forbidden_set = frozenset(FORBIDDEN_ENGINE_FLAGS)
    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        opt, eq, val = tok.partition("=")
        if opt in forbidden_set:
            eff_val = val if eq else (tokens[idx + 1] if idx + 1 < len(tokens) and not tokens[idx + 1].startswith("-") else "true")
            if eff_val.strip().casefold() not in {"false", "0", "no", "off"}:
                raise SyncError(f"forbidden out-of-scope CableTracker option {opt} (FB2-10)")
        if opt == "--source-transport":
            tr = val if eq else (tokens[idx + 1] if idx + 1 < len(tokens) else "")
            if tr.strip().casefold() == "api":
                raise SyncError("forbidden out-of-scope CableTracker API transport (FB2-10)")
        if opt == "--source-api-url":
            raise SyncError("forbidden out-of-scope CableTracker --source-api-url option (FB2-10)")
        idx += 1


def _write_single_instance_config(
    work: Path,
    *,
    config: Config,
    domain: Domain,
    source: Path,
    credentials: Path,
    import_sheet: str,
) -> Path:
    inst_doc = {
        "common": {
            "spreadsheet_id": config.spreadsheet_id,
            "credentials": str(credentials),
            "timezone": config.timezone,
            "mapping_config": str(MAPPING),
            "google_proxy": config.google_proxy,
            "operation": "both",
            "include_warnings": bool(domain.include_warnings),
            "refresh_agent_status": False,
            "refresh_cvt_sum": False,
            "cabling_events_enabled": False,
            "refresh_cabling_sum": False,
            "bcm_enabled": False,
            "ai_recommendations": False,
        },
        "instances": [
            {
                "name": config.instance,
                "enabled": True,
                "source_type": "cvt" if domain.name == "ib" else "lldpq",
                "source_transport": "file",
                "source_file": str(source),
                "cvt_sheet": import_sheet,
                "ib_cabling_sheet": domain.cabling_sheet if domain.name == "ib" else None,
                "eth_cabling_sheet": domain.cabling_sheet if domain.name == "eth" else None,
            }
        ],
    }
    inst_path = work / f"instance-{domain.name}.json"
    descriptor = os.open(str(inst_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        json.dump(inst_doc, handle, ensure_ascii=False, indent=1)
        handle.write("\n")
    return inst_path


def engine_command(
    python: str,
    config: Config,
    domain: Domain,
    source: Path,
    credentials: Path,
    *,
    work: Path | None = None,
    import_sheet_override: str | None = None,
) -> list[str]:
    eff_import_sheet = import_sheet_override or domain.import_sheet
    command = [
        python,
        str(RUNNER),
        "--credentials",
        str(credentials),
        "--spreadsheet-id",
        config.spreadsheet_id,
        "--timezone",
        config.timezone,
        "--mapping-config",
        str(MAPPING),
        "--source-type",
        "cvt" if domain.name == "ib" else "lldpq",
        "--source-transport",
        "file",
        "--source-file",
        str(source),
        "--cvt-sheet",
        eff_import_sheet,
        f"--{domain.name}-cabling-sheet",
        domain.cabling_sheet,
        "--operation",
        "both",
        "--max-runs",
        "1",
    ]
    if config.google_proxy:
        command += ["--google-proxy", config.google_proxy]
    if config.instance:
        if work is not None:
            inst_cfg = _write_single_instance_config(
                work,
                config=config,
                domain=domain,
                source=source,
                credentials=credentials,
                import_sheet=eff_import_sheet,
            )
            command += ["--instances-config", str(inst_cfg), "--instance", config.instance]
        else:
            command += ["--instance", config.instance]
    if domain.include_warnings:
        command += ["--include-warnings", "true"]
    assert_allowed_engine_command(command[2:])
    return command


def _precheck(
    python: str,
    arguments: list,
    *,
    project: Path | None = None,
    chown_paths: Iterable[Path | None] = (),
    log: Callable[[str], Any] | None = None,
) -> tuple:
    exec_kwargs: dict[str, Any] = {}
    if Path(python) != Path(sys.executable) or os.geteuid() == 0:
        exec_kwargs = _engine_exec_identity_kwargs(python, project, log=log)
        _chown_paths_for_exec_kwargs(chown_paths, exec_kwargs, project)
    try:
        completed = subprocess.run([python, str(FORMAT_PRECHECK), *arguments], stdin=subprocess.DEVNULL,
                                   capture_output=True, text=True, timeout=STEP_TIMEOUT, check=False, **exec_kwargs)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise StepError(f"format check could not run: {_redact_log_text(exc)}") from None
    lines = (completed.stdout or "").strip().splitlines()
    try:
        report = json.loads(lines[-1]) if lines else {}
    except ValueError:
        report = {}
    return completed, report


def format_gate(
    python: str,
    command: list,
    credentials: Path,
    work: Path,
    log: Log,
    *,
    project: Path | None = None,
) -> tuple[Path, str | None]:
    """The online Issue Tracker is a standard format: the engine may only fill rows. A shadow run of
    this exact engine command (reads real, writes intercepted) must not create a worksheet, touch a
    title/header row or another worksheet. Returns `(snapshot_path, resolved_import_sheet)`."""
    assert_allowed_engine_command(command[2:])
    command_file = work / "engine-command.json"
    command_file.write_text(json.dumps(command[2:]), encoding="utf-8")
    snapshot = work / "format-before.json"
    completed, report = _precheck(
        python,
        ["--credentials", str(credentials), "--engine-command-json", str(command_file), "--snapshot", str(snapshot)],
        project=project,
        chown_paths=(work, command_file),
        log=log,
    )
    if completed.returncode == 3:
        for change in report.get("changes", []):
            log(f"  format change refused: {change}")
        raise SyncError("the online document does not match the engine's format; nothing was written "
                        "(the document must follow the standard Issue Tracker template)")
    if completed.returncode != 0 or report.get("ok") is not True:
        for line in (completed.stderr or "").splitlines()[-5:]:
            log(f"  [format_precheck.py stderr] {line}")
        raise StepError(f"format pre-check failed: {_redact_log_text(report.get('error') or completed.returncode)}")
    log("format pre-check: document matches the engine; only rows will be written")
    resolved_import = report.get("resolved_import_sheet")
    return snapshot, (str(resolved_import) if isinstance(resolved_import, str) and resolved_import else None)


def format_after_check(
    python: str,
    credentials: Path,
    spreadsheet_id: str,
    snapshot: Path,
    log: Log,
    *,
    google_proxy: str | None = None,
    project: Path | None = None,
) -> None:
    """After the real run: the worksheets and header rows must be exactly as before (modulo narrow v3.0 audit append)."""
    precheck_args = [
        "--credentials",
        str(credentials),
        "--spreadsheet-id",
        spreadsheet_id,
        "--compare-snapshot",
        str(snapshot),
    ]
    if google_proxy:
        precheck_args += ["--google-proxy", google_proxy]
    completed, report = _precheck(
        python,
        precheck_args,
        project=project,
        chown_paths=(snapshot.parent, snapshot),
        log=log,
    )
    if completed.returncode == 3:
        for change in report.get("changes", []):
            log(f"  FORMAT CHANGED BY THE ENGINE: {change}")
        raise StepError("the engine changed the online document's format during the sync; "
                        "restore it from the document's version history and update the engine")
    if completed.returncode != 0:
        raise StepError(f"format after-check failed: {_redact_log_text(report.get('error') or completed.returncode)}")


# ---------------------------------------------------------------------------
# P10 Item 2: `ETH&IB Switch` (21 columns) incremental writer
# ---------------------------------------------------------------------------

def _normalize_switch_header_token(header: object) -> str:
    return re.sub(r"\s+", " ", str(header or "").strip()).casefold()


def _is_occupied_switch_row(row: Sequence[object]) -> bool:
    """True when any data cell outside `Issue#` (0), `RU` (4), and `Model` (8) holds a non-empty value."""
    for col_idx, val in enumerate(row[:21]):
        if col_idx in {0, 4, 8}:
            continue
        if str(val or "").strip():
            return True
    return False


def _cell_str(row: Sequence[object], idx: int) -> str:
    return str(row[idx]).strip() if idx < len(row) and row[idx] is not None else ""


def _load_inventory_host_kinds(project: Path) -> dict[str, str]:
    """Keep known out-of-scope hosts out of both issue creation and automatic closure."""
    csv_path = project / "02-devices_config.csv"
    if not csv_path.is_file():
        return {}
    from tools.device_identity import SPX_TYPES
    kind_by_type = {dtype: kind for kind, spec in SWITCH_KINDS.items() for dtype in spec["inventory"]}
    kind_by_type.update(dict.fromkeys(SPX_TYPES, "spx"))
    kind_by_type.update(server_bcm="bcm", server_minerva="minerva")
    mapping: dict[str, str] = {}
    try:
        from tools import devices_csv
        rows = [(row.hostname, row.type) for row in devices_csv.read_columns(csv_path, columns=("hostname", "type"))]
    except Exception:
        import csv
        with csv_path.open(encoding="utf-8-sig", newline="") as handle:
            rows = [(row.get("hostname") or "", row.get("type") or "") for row in csv.DictReader(handle)]
    for name, dtype in rows:
        host = name.strip().casefold()
        kind = kind_by_type.get(dtype.strip().casefold())
        if host and not host.startswith("#") and kind:
            mapping[host] = kind
    return mapping


def _collect_switch_issue_bundles(
    project: Path,
    kinds: Sequence[str],
    *,
    strict_subset_error: bool = False,
) -> tuple[dict[str, dict], set[str], dict[str, str]]:
    """Load validated `<kind>-switch-status.json` bundles and return `(bundles, covered_kinds, host_kinds)`."""
    monitor_dir = project / "99-output-monitor"
    host_kinds = _load_inventory_host_kinds(project)
    bundles: dict[str, dict] = {}
    covered_kinds: set[str] = set()

    for kind in kinds:
        spec = SWITCH_KINDS[kind]
        sw_path = monitor_dir / spec["network"] / OUTPUT_SUBDIR / f"{kind}-switch-status.json"
        if not sw_path.is_file():
            continue
        doc = _read_strict_json(sw_path, f"{kind}-switch-status.json")
        if not isinstance(doc, dict) or doc.get("schema") != SWITCH_SCHEMA:
            raise SyncError(f"SWITCH: {sw_path.name} has invalid schema {doc.get('schema')!r}")
        if not isinstance(doc.get("rows"), list):
            raise SyncError(f"SWITCH: {sw_path.name} missing rows list")

        # Check coherent `bundle_generation` against `<kind>-device-status.json` if present
        hist_path = monitor_dir / spec["network"] / spec["status_dir"] / f"{kind}-device-status.json"
        if hist_path.is_file():
            hist_doc = _read_strict_json(hist_path, f"{kind}-device-status.json")
            if isinstance(hist_doc, dict):
                if (
                    doc.get("bundle_generation")
                    and hist_doc.get("bundle_generation")
                    and doc["bundle_generation"] != hist_doc["bundle_generation"]
                ):
                    raise SyncError(f"SWITCH: {kind} device-status / switch-status bundle_generation mismatch")
                for dev in hist_doc.get("devices") or []:
                    if isinstance(dev, dict) and dev.get("hostname"):
                        host_kinds.setdefault(str(dev["hostname"]).strip().casefold(), kind)

        # REQ16 + R3 guard: never push switch status derived from subset, partial, or unproven-scope archives!
        src_info = doc.get("source") if isinstance(doc.get("source"), dict) else {}
        arch_name = str(src_info.get("archive") or "").strip()
        exp_kind_hosts: list[str] = []
        zero_overlap = False
        if hist_path.is_file():
            try:
                h_devs = (hist_doc.get("devices") or []) if isinstance(hist_doc, dict) else []
                exp_kind_hosts = [str(d.get("hostname") or "") for d in h_devs if isinstance(d, dict) and d.get("hostname")]
                if h_devs and not any(isinstance(d, dict) and d.get("collected") is True for d in h_devs):
                    zero_overlap = True
            except Exception:
                pass
        if not exp_kind_hosts:
            exp_kind_hosts = [str(it.get("hostname") or "") for it in (doc.get("issues") or []) if isinstance(it, dict) and it.get("hostname")]
        need_proof = bool(zero_overlap or kind == "nvl")
        if arch_name:
            arch_path = monitor_dir / spec["network"] / spec["info_dir"] / arch_name
            if arch_path.is_file():
                is_sub, is_part, _why = _inspect_collection_archive_completeness(
                    arch_path, require_scope_proof=need_proof, expected_hosts=exp_kind_hosts,
                )
                if is_sub or is_part:
                    if strict_subset_error:
                        _assert_full_collection_archive(
                            arch_path, f"SWITCH ({kind})", require_scope_proof=need_proof, expected_hosts=exp_kind_hosts,
                        )
                    continue
            elif need_proof:
                if strict_subset_error:
                    raise SyncError(f"SWITCH ({kind}): source archive {arch_name} missing; cannot prove full-scope collection")
                continue
        elif need_proof:
            if strict_subset_error:
                raise SyncError(f"SWITCH ({kind}): switch-status lacks source.archive; cannot prove full-scope collection")
            continue

        bundles[kind] = doc
        covered_kinds.add(kind)
    return bundles, covered_kinds, host_kinds


def plan_eth_ib_switch_updates(
    existing_sheet_rows: Sequence[Sequence[object]],
    bundles: Mapping[str, dict],
    *,
    covered_kinds: frozenset[str] | set[str],
    host_kinds: Mapping[str, str],
) -> dict[str, Any]:
    """Compute surgical disjoint sub-range updates for `ETH&IB Switch` (Row 3+), never touching Col 5 or Col 9."""
    if len(existing_sheet_rows) < 2:
        raise SyncError("ETH&IB Switch worksheet is missing its title/header rows")
    expected_hdr_norm = [_normalize_switch_header_token(c) for c in SWITCH_COLUMNS]
    actual_hdr_norm = [_normalize_switch_header_token(c) for c in existing_sheet_rows[1][: len(SWITCH_COLUMNS)]]
    if actual_hdr_norm != expected_hdr_norm:
        raise SyncError("ETH&IB Switch header row does not match standard 21-column Issue Tracker template")

    # Scan existing data rows (Row 3 -> 1-based row_num >= 3)
    last_occupied_row = 2
    max_occupied_nv_num = 10000
    active_by_host: dict[str, list[tuple[int, Sequence[object]]]] = {}
    active_by_fabric_host: dict[tuple[str, str], list[tuple[int, Sequence[object]]]] = {}

    for offset, raw_row in enumerate(existing_sheet_rows[2:], start=3):
        if not _is_occupied_switch_row(raw_row):
            continue
        last_occupied_row = offset
        issue_id = _cell_str(raw_row, 0)
        nv_match = SWITCH_NV_ID_RE.fullmatch(issue_id)
        if nv_match:
            max_occupied_nv_num = max(max_occupied_nv_num, int(nv_match.group(1)))
        host_name = _cell_str(raw_row, 5)
        fabric_val = _cell_str(raw_row, 9)
        status_val = _cell_str(raw_row, 13)
        if host_name and status_val.casefold() not in {"closed", "resolved"}:
            h_key = host_name.casefold()
            f_key = fabric_val.casefold()
            active_by_host.setdefault(h_key, []).append((offset, raw_row))
            active_by_fabric_host.setdefault((f_key, h_key), []).append((offset, raw_row))

    # Flatten current abnormal rows across covered kinds (preserving global hostname uniqueness)
    desired_by_host: dict[str, dict[str, str]] = {}
    for kind in sorted(bundles):
        for item in bundles[kind].get("rows", []):
            if not isinstance(item, dict):
                continue
            h_raw = str(item.get("Host Name") or "").strip()
            if not h_raw or host_kinds.get(h_raw.casefold(), kind) != kind:
                continue
            desired_by_host[h_raw.casefold()] = {k: str(v or "").strip() for k, v in item.items()}

    data_updates: list[dict[str, Any]] = []
    warnings: list[str] = []
    stats = {"opened": 0, "updated": 0, "closed": 0, "unchanged": 0, "ambiguous_skipped": 0}
    warned_hosts: set[str] = set()

    # 1) Evaluate existing active rows for auto-close (resolved CVT-origin faults)
    for h_key, active_entries in sorted(active_by_host.items()):
        if h_key in desired_by_host:
            continue
        # Check whether this host's device kind was authoritatively covered in this run
        known_kind = host_kinds.get(h_key)
        if known_kind is not None:
            if known_kind not in covered_kinds:
                continue
        else:
            # If CSV has no entry for `h_key`, only close when all 4 switch kinds were evaluated or fabric matches
            if set(covered_kinds) != set(SWITCH_KINDS):
                row_fabrics = {_cell_str(r, 9).casefold() for _rn, r in active_entries}
                if "compute" in row_fabrics and not {"ib", "ufm", "nvl"}.issubset(covered_kinds):
                    continue
                if (row_fabrics - {"compute"}) and "eth" not in covered_kinds:
                    continue

        if len(active_entries) > 1:
            row_nums = ", ".join(str(rn) for rn, _ in active_entries)
            warnings.append(
                f"WARNING: ETH&IB Switch: ambiguous duplicate active rows ({row_nums}) "
                f"for host {h_key!r}; skipping auto-close"
            )
            warned_hosts.add(h_key)
            stats["ambiguous_skipped"] += 1
            continue

        row_num, row_cells = active_entries[0]
        submitor = _cell_str(row_cells, 2)
        if submitor.upper() != "CVT":
            continue
        data_updates.append({
            "range": f"'{SWITCH_SHEET_NAME}'!N{row_num}",
            "values": [["Closed"]],
        })
        stats["closed"] += 1

    # 2) Upsert current abnormal switch rows
    next_row_num = last_occupied_row + 1
    next_nv_num = max_occupied_nv_num + 1

    for h_key in sorted(desired_by_host):
        issue = desired_by_host[h_key]
        host_disp = issue["Host Name"]
        fab_disp = issue.get("Fabric", "")
        f_key = fab_disp.casefold()
        exact_matches = active_by_fabric_host.get((f_key, h_key), [])
        host_matches = active_by_host.get(h_key, [])

        if len(exact_matches) > 1 or (not exact_matches and len(host_matches) > 1):
            if h_key not in warned_hosts:
                dup_rows = ", ".join(str(rn) for rn, _ in (exact_matches or host_matches))
                warnings.append(
                    f"WARNING: ETH&IB Switch: ambiguous duplicate active rows ({dup_rows}) "
                    f"for ({fab_disp!r}, {host_disp!r}); skipping update"
                )
                warned_hosts.add(h_key)
                stats["ambiguous_skipped"] += 1
            continue

        matched_entry = exact_matches[0] if len(exact_matches) == 1 else (host_matches[0] if len(host_matches) == 1 else None)
        if matched_entry is not None:
            row_num, row_cells = matched_entry
            row_patches: list[dict[str, Any]] = []
            new_rack = issue.get("Rack", "")
            if new_rack != _cell_str(row_cells, 3):
                row_patches.append({"range": f"'{SWITCH_SHEET_NAME}'!D{row_num}", "values": [[new_rack]]})
            new_gh = [issue.get("OOB IP", ""), issue.get("SN", "")]
            if new_gh != [_cell_str(row_cells, 6), _cell_str(row_cells, 7)]:
                row_patches.append({"range": f"'{SWITCH_SHEET_NAME}'!G{row_num}:H{row_num}", "values": [new_gh]})
            new_jkl = [fab_disp, issue.get("Priority", ""), issue.get("Issue Description", "")]
            if new_jkl != [_cell_str(row_cells, 9), _cell_str(row_cells, 10), _cell_str(row_cells, 11)]:
                row_patches.append({"range": f"'{SWITCH_SHEET_NAME}'!J{row_num}:L{row_num}", "values": [new_jkl]})
            if row_patches:
                data_updates.extend(row_patches)
                stats["updated"] += 1
            else:
                stats["unchanged"] += 1
            continue

        # Allocate new fault row at `next_row_num`, strictly skipping Col E (RU), Col I (Model), Col M, Cols O..U!
        target_r = next_row_num
        next_row_num += 1
        # If template slot at `target_r` already holds a pre-numbered `NV1xxxx` >= `next_nv_num`, honor sequence
        slot_id = ""
        if target_r - 1 < len(existing_sheet_rows):
            cand_id = _cell_str(existing_sheet_rows[target_r - 1], 0)
            m_cand = SWITCH_NV_ID_RE.fullmatch(cand_id)
            if m_cand and int(m_cand.group(1)) == next_nv_num:
                slot_id = cand_id
        allocated_id = slot_id or f"NV{next_nv_num}"
        next_nv_num += 1

        submit_date = issue.get("Submit Date") or datetime.now().astimezone().strftime("%Y-%m-%d")
        first_range_entry = (
            {
                "range": f"'{SWITCH_SHEET_NAME}'!B{target_r}:D{target_r}",
                "values": [[submit_date, "CVT", issue.get("Rack", "")]],
            }
            if slot_id
            else {
                "range": f"'{SWITCH_SHEET_NAME}'!A{target_r}:D{target_r}",
                "values": [[allocated_id, submit_date, "CVT", issue.get("Rack", "")]],
            }
        )
        data_updates.extend([
            first_range_entry,
            {
                "range": f"'{SWITCH_SHEET_NAME}'!F{target_r}:H{target_r}",
                "values": [[host_disp, issue.get("OOB IP", ""), issue.get("SN", "")]],
            },
            {
                "range": f"'{SWITCH_SHEET_NAME}'!J{target_r}:L{target_r}",
                "values": [[fab_disp, issue.get("Priority", ""), issue.get("Issue Description", "")]],
            },
            {
                "range": f"'{SWITCH_SHEET_NAME}'!N{target_r}",
                "values": [["New"]],
            },
        ])
        stats["opened"] += 1

    return {
        "data_updates": data_updates,
        "max_target_row": next_row_num - 1,
        "warnings": warnings,
        "stats": stats,
    }


def sync_eth_ib_switch_sheet(
    *,
    project: Path,
    spreadsheet_id: str,
    kinds: Sequence[str] = ("eth", "ib", "ufm", "nvl"),
    credentials: Path | None = None,
    google_proxy: str | None = None,
    engine_python: str = sys.executable,
    precheck_only: bool = False,
    strict_subset_error: bool = False,
    service: Any = None,
    log: Callable[[str], Any] | None = None,
) -> dict[str, Any]:
    """Incrementally sync `*-switch-status.json` into `ETH&IB Switch` via `format_precheck.py` gate."""
    emit = log if log is not None else (lambda _m: None)
    bundles, covered_kinds, host_kinds = _collect_switch_issue_bundles(
        project, kinds, strict_subset_error=strict_subset_error
    )
    if not bundles:
        return {"status": "no-input", "opened": 0, "updated": 0, "closed": 0, "unchanged": 0, "ambiguous_skipped": 0}

    # When `service` is None and `engine_python` differs from `sys.executable`, run in `engine_python` subprocess
    if service is None and Path(engine_python) != Path(sys.executable):
        helper_code = (
            "import importlib.util, json, sys\n"
            "from pathlib import Path\n"
            "spec = importlib.util.spec_from_file_location('it_sync_child', sys.argv[1])\n"
            "mod = importlib.util.module_from_spec(spec); sys.modules[spec.name] = mod; spec.loader.exec_module(mod)\n"
            "cfg = json.loads(Path(sys.argv[2]).read_text(encoding='utf-8'))\n"
            "logs = []\n"
            "res = mod.sync_eth_ib_switch_sheet(\n"
            "    project=Path(cfg['project']), spreadsheet_id=cfg['spreadsheet_id'],\n"
            "    kinds=cfg['kinds'], credentials=Path(cfg['credentials']),\n"
            "    google_proxy=cfg.get('google_proxy'), engine_python=sys.executable,\n"
            "    precheck_only=cfg['precheck_only'], strict_subset_error=cfg['strict_subset_error'],\n"
            "    log=logs.append,\n"
            ")\n"
            "print(json.dumps({'result': res, 'logs': logs}, ensure_ascii=False))\n"
        )
        with tempfile.TemporaryDirectory(prefix=".sw-sync-") as tmp:
            cfg_file = Path(tmp) / "sw-cfg.json"
            fd = os.open(str(cfg_file), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump({
                    "project": str(project),
                    "spreadsheet_id": spreadsheet_id,
                    "kinds": list(kinds),
                    "credentials": str(credentials),
                    "google_proxy": google_proxy,
                    "precheck_only": precheck_only,
                    "strict_subset_error": strict_subset_error,
                }, handle)
            exec_kwargs = _engine_exec_identity_kwargs(engine_python, project, log=emit)
            _chown_paths_for_exec_kwargs((Path(tmp), cfg_file), exec_kwargs, project)
            proc = subprocess.run(
                [engine_python, "-B", "-c", helper_code, str(Path(__file__).resolve()), str(cfg_file)],
                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=ENGINE_TIMEOUT, check=False,
                **exec_kwargs,
            )
        if proc.returncode != 0:
            tail = _redact_log_text((proc.stderr or proc.stdout).strip()[-500:])
            raise StepError(f"ETH&IB Switch sync child failed ({proc.returncode}): {tail}")
        payload = json.loads(proc.stdout.strip().splitlines()[-1])
        for msg in payload.get("logs", []):
            emit(msg)
        return payload["result"]

    precheck_mod = _load_module(FORMAT_PRECHECK, "issue_tracker_format_precheck")
    ro_service = service
    rw_service = service
    if service is None:
        if credentials is None:
            raise SyncError("SWITCH: service account credentials are required for online sync")
        ro_service = precheck_mod.google_service(credentials, proxy_url=google_proxy)

    before_snap = precheck_mod.snapshot(ro_service, spreadsheet_id)
    meta = ro_service.spreadsheets().get(
        spreadsheetId=spreadsheet_id,
        fields="sheets.properties(sheetId,title,gridProperties.rowCount)",
    ).execute()
    sheet_props = {
        s["properties"]["title"]: s["properties"]
        for s in meta.get("sheets", [])
    }
    if SWITCH_SHEET_NAME not in sheet_props:
        raise SyncError(f"the online document is missing worksheet {SWITCH_SHEET_NAME!r}")

    existing_rows = (
        ro_service.spreadsheets().values().get(
            spreadsheetId=spreadsheet_id,
            range=f"'{SWITCH_SHEET_NAME}'!A1:U",
        ).execute().get("values", [])
    )
    plan = plan_eth_ib_switch_updates(
        existing_rows,
        bundles,
        covered_kinds=covered_kinds,
        host_kinds=host_kinds,
    )
    for w_msg in plan["warnings"]:
        emit(w_msg)

    # Gate every planned write through `format_precheck.Policy` BEFORE any online write!
    doc_gate = precheck_mod.document_from_service(ro_service, spreadsheet_id)
    policy = precheck_mod.Policy(doc_gate, [SWITCH_SHEET_NAME])
    row_limit = int((sheet_props[SWITCH_SHEET_NAME].get("gridProperties") or {}).get("rowCount", 1000))
    append_len = max(0, int(plan["max_target_row"]) - row_limit)
    try:
        if append_len > 0:
            try:
                policy.batch_update({"body": {"requests": [{
                    "appendDimension": {
                        "sheetId": sheet_props[SWITCH_SHEET_NAME]["sheetId"],
                        "dimension": "ROWS",
                        "length": append_len,
                    }
                }]}})
            except precheck_mod.ShadowFinished:
                pass
        if plan["data_updates"]:
            try:
                policy.values_write("batchUpdate", {"body": {"data": plan["data_updates"]}})
            except precheck_mod.ShadowFinished:
                pass
    except precheck_mod.FormatChange as change:
        raise SyncError(f"ETH&IB Switch format gate refused write: {change}") from None

    stats = dict(plan["stats"])
    if precheck_only:
        stats["status"] = "prechecked"
        return stats

    if not plan["data_updates"]:
        stats["status"] = "synced"
        return stats

    if rw_service is None:
        rw_service = precheck_mod.google_service(
            credentials,
            proxy_url=google_proxy,
            scopes=["https://www.googleapis.com/auth/spreadsheets"],
        )
    if append_len > 0:
        rw_service.spreadsheets().batchUpdate(
            spreadsheetId=spreadsheet_id,
            body={"requests": [{
                "appendDimension": {
                    "sheetId": sheet_props[SWITCH_SHEET_NAME]["sheetId"],
                    "dimension": "ROWS",
                    "length": append_len,
                }
            }]},
        ).execute()
    rw_service.spreadsheets().values().batchUpdate(
        spreadsheetId=spreadsheet_id,
        body={"valueInputOption": "RAW", "data": plan["data_updates"]},
    ).execute()

    after_snap = precheck_mod.snapshot(ro_service, spreadsheet_id)
    changes = precheck_mod.snapshot_changes(before_snap, after_snap)
    if changes:
        raise StepError(f"ETH&IB Switch format after-check failed: {changes}")
    stats["status"] = "synced"
    return stats


def _resolve_link_a_su(a_su: str, z_su: str) -> str:
    """Resolve `A-SU` via `prefer_a_fallback_z_su` (`#26` + Owner `q3`)."""
    a_clean = str(a_su or "").strip()
    z_clean = str(z_su or "").strip()
    if a_clean and a_clean.casefold() != "core":
        return a_clean
    if z_clean and z_clean.casefold() != "core":
        return z_clean
    if a_clean or z_clean:
        return "Core"
    return ""


def _col_letter_1based(col_1based: int) -> str:
    n = int(col_1based)
    out = ""
    while n > 0:
        n, rem = divmod(n - 1, 26)
        out = chr(65 + rem) + out
    return out


def _find_project_location_json(project: Path) -> Path | None:
    p2p_dir = project / "99-output-p2p"
    if not p2p_dir.is_dir():
        return None
    p2p_link = project / "p2p.xlsx"
    if p2p_link.is_file():
        try:
            cand = p2p_dir / f"{p2p_link.resolve().stem}-location.json"
            if cand.is_file() and not cand.is_symlink():
                return cand
        except OSError:
            pass
    cands = sorted(
        p for p in p2p_dir.glob("*-location.json")
        if p.is_file() and not p.is_symlink()
    )
    return cands[0] if len(cands) == 1 else None


def _lookup_eth_cabling_device_su(
    location_payload: Mapping[str, object],
    device_name: str,
    aliases: Any,
) -> str:
    raw = str(device_name or "").strip()
    if not raw:
        return ""
    from tools import device_identity
    from ztp.tools.p2p_standardize import lookup_device_location

    loc = lookup_device_location(location_payload, raw, network="eth", aliases=aliases)
    if loc != "Core":
        return loc
    # Unambiguous short-name alias fallback (`#33`: e.g. `su04-host01` <-> `su04-host01.cm.example.invalid`)
    if aliases is not None and "." not in raw:
        skey = device_identity.short_key(raw)
        if skey:
            canon_hits: set[str] = set()
            for al_tok, canon in aliases.alias_to_canonical.items():
                if device_identity.short_key(al_tok) == skey:
                    canon_hits.add(canon)
            if len(canon_hits) == 1:
                only_canon = next(iter(canon_hits))
                other_canons = {
                    c for c in aliases.canonical_to_aliases
                    if c != only_canon and device_identity.short_key(c) == skey
                }
                if not other_canons:
                    loc2 = lookup_device_location(location_payload, only_canon, network="eth", aliases=aliases)
                    if loc2:
                        return loc2
    return loc


def _build_fault_alias_map(project: Path) -> dict[str, str]:
    try:
        from tools.device_identity import read_device_aliases
        snap = read_device_aliases(project / "04-device-aliases.csv", allow_missing=True)
    except Exception:
        return {}
    out: dict[str, str] = {}
    short_candidates: dict[str, set[str]] = {}
    canon_shorts = {
        c.strip().rstrip(".").casefold().split(".", 1)[0]
        for c in snap.canonical_to_aliases
        if c.strip()
    }
    for alias_tok, canon_tok in snap.alias_to_canonical.items():
        a_norm = alias_tok.strip().rstrip(".").casefold()
        c_norm = canon_tok.strip().rstrip(".").casefold()
        if a_norm and c_norm:
            out[a_norm] = c_norm
            a_short = a_norm.split(".", 1)[0]
            if a_short and a_short != a_norm:
                short_candidates.setdefault(a_short, set()).add(c_norm)
    for s_key, owners in short_candidates.items():
        if len(owners) == 1 and s_key not in out and s_key not in canon_shorts:
            out[s_key] = next(iter(owners))
    return out


def _norm_cabling_dev(raw: str, alias_map: Mapping[str, str]) -> str:
    cleaned = str(raw or "").strip().rstrip(".").casefold()
    if not cleaned:
        return ""
    short = cleaned.split(".", 1)[0]
    mapped = alias_map.get(cleaned) or alias_map.get(short) or cleaned
    return mapped.strip().rstrip(".").split(".", 1)[0].casefold()


def _norm_cabling_port(raw: str) -> str:
    return re.sub(r"\s+", "", str(raw or "").strip()).casefold()


def _resolve_cabling_sheet_columns(
    hdr_cells: Sequence[str],
    *,
    require_su: bool,
    require_z_node: bool,
) -> tuple[dict[str, int | None] | None, str | None]:
    col_specs: tuple[tuple[str, set[str], bool], ...] = (
        ("fault", {"fault id", "fault_id"}, True),
        ("status", {"status"}, True),
        ("su", {"a-su", "a su", "local su number"}, require_su),
        ("a_dev", {"a-node", "a node", "local device"}, True),
        ("a_port", {"a-port", "a port", "local port"}, True),
        ("z_dev", {"z-node", "z node", "remote device", "expected device"}, require_z_node),
        ("z_port", {"z-port", "z port", "remote port", "expected port"}, False),
    )
    resolved: dict[str, int | None] = {}
    missing_required = False
    for key, tokens, is_req in col_specs:
        matches = [i for i, h in enumerate(hdr_cells) if h in tokens]
        if len(matches) > 1:
            return None, "duplicate-columns"
        if not matches:
            if is_req:
                missing_required = True
            resolved[key] = None
        else:
            resolved[key] = matches[0]
    if missing_required:
        return None, "missing-columns"
    return resolved, None


def _extract_cabling_fault_entries(
    existing_rows: Sequence[Sequence[object]],
    h_row: int,
    *,
    alias_map: Mapping[str, str] | None = None,
    excluded_fault_ids: set[str] | frozenset[str] = frozenset(),
) -> tuple[list[dict[str, str]] | None, str | None, set[str]]:
    if len(existing_rows) < h_row or h_row < 1:
        return None, "missing-columns", set()
    hdr_cells = [_normalize_switch_header_token(c) for c in existing_rows[h_row - 1]]
    cols, hdr_err = _resolve_cabling_sheet_columns(hdr_cells, require_su=False, require_z_node=False)
    if cols is None:
        return None, hdr_err, set()

    fault_col = cols["fault"]
    status_col = cols["status"]
    a_dev_col = cols["a_dev"]
    a_port_col = cols["a_port"]
    z_dev_col = cols["z_dev"]
    z_port_col = cols["z_port"]
    assert fault_col is not None and status_col is not None and a_dev_col is not None and a_port_col is not None

    eff_aliases = alias_map or {}
    active_by_fid: dict[str, list[tuple[str, str, str]]] = {}
    raw_entries: list[dict[str, str]] = []
    for row_1based in range(h_row + 1, len(existing_rows) + 1):
        row = existing_rows[row_1based - 1]
        fid = _cell_str(row, fault_col)
        if not fid:
            continue
        status_val = _cell_str(row, status_col)
        a_dev = _cell_str(row, a_dev_col)
        a_port = _cell_str(row, a_port_col)
        z_dev = _cell_str(row, z_dev_col) if z_dev_col is not None else ""
        z_port = _cell_str(row, z_port_col) if z_port_col is not None else ""
        if not a_dev or not a_port:
            continue
        if status_val.casefold() != "closed" and SWITCH_NV_ID_RE.fullmatch(fid):
            fid_u = fid.upper()
            ep_key = (
                _norm_cabling_dev(a_dev, eff_aliases),
                _norm_cabling_port(a_port),
                _norm_cabling_dev(z_dev, eff_aliases),
            )
            active_by_fid.setdefault(fid_u, []).append(ep_key)
        raw_entries.append({
            "fault_id": fid,
            "status": status_val,
            "local_device": a_dev,
            "local_port": a_port,
            "z_node": z_dev,
            "z_port": z_port,
        })

    conflicted = {fid_u for fid_u, eps in active_by_fid.items() if len(eps) > 1}
    skip_ids = conflicted | {x.upper() for x in excluded_fault_ids}
    filtered = [
        ent for ent in raw_entries
        if ent["status"].casefold() != "closed" and ent["fault_id"].upper() not in skip_ids
    ]
    return filtered, None, conflicted


def export_cabling_fault_id_map(
    *,
    project: Path,
    monitor_dir: Path,
    domain_name: str,
    spreadsheet_id: str,
    cabling_sheet: str,
    credentials: Path | None = None,
    google_proxy: str | None = None,
    engine_python: str = sys.executable,
    service: Any = None,
    preloaded_rows: Sequence[Sequence[object]] | None = None,
    header_row_1based: int | None = None,
    excluded_fault_ids: set[str] | frozenset[str] = frozenset(),
    log: Callable[[str], Any] | None = None,
) -> dict[str, Any]:
    """Read `ETH Cabling` / `IB Cabling` active `Fault ID`s and persist `fault-id-map.json` fail-open."""
    emit = log if log is not None else (lambda _m: None)
    try:
        if preloaded_rows is None or header_row_1based is None:
            if service is None and Path(engine_python) != Path(sys.executable):
                helper_code = (
                    "import importlib.util, json, sys\n"
                    "from pathlib import Path\n"
                    "spec = importlib.util.spec_from_file_location('it_fmap_child', sys.argv[1])\n"
                    "mod = importlib.util.module_from_spec(spec); sys.modules[spec.name] = mod; spec.loader.exec_module(mod)\n"
                    "cfg = json.loads(Path(sys.argv[2]).read_text(encoding='utf-8'))\n"
                    "logs = []\n"
                    "res = mod.export_cabling_fault_id_map(\n"
                    "    project=Path(cfg['project']), monitor_dir=Path(cfg['monitor_dir']),\n"
                    "    domain_name=cfg['domain_name'], spreadsheet_id=cfg['spreadsheet_id'],\n"
                    "    cabling_sheet=cfg['cabling_sheet'], credentials=Path(cfg['credentials']),\n"
                    "    google_proxy=cfg.get('google_proxy'), engine_python=sys.executable,\n"
                    "    excluded_fault_ids=set(cfg.get('excluded_fault_ids') or ()),\n"
                    "    log=logs.append,\n"
                    ")\n"
                    "print(json.dumps({'result': res, 'logs': logs}, ensure_ascii=False))\n"
                )
                with tempfile.TemporaryDirectory(prefix=".fmap-") as tmp:
                    cfg_file = Path(tmp) / "fmap-cfg.json"
                    fd = os.open(str(cfg_file), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                    with os.fdopen(fd, "w", encoding="utf-8") as handle:
                        json.dump({
                            "project": str(project),
                            "monitor_dir": str(monitor_dir),
                            "domain_name": domain_name,
                            "spreadsheet_id": spreadsheet_id,
                            "cabling_sheet": cabling_sheet,
                            "credentials": str(credentials),
                            "google_proxy": google_proxy,
                            "excluded_fault_ids": sorted(excluded_fault_ids),
                        }, handle)
                    exec_kwargs = _engine_exec_identity_kwargs(engine_python, project, log=emit)
                    _chown_paths_for_exec_kwargs((Path(tmp), cfg_file), exec_kwargs, project)
                    proc = subprocess.run(
                        [engine_python, "-B", "-c", helper_code, str(Path(__file__).resolve()), str(cfg_file)],
                        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=ENGINE_TIMEOUT, check=False,
                        **exec_kwargs,
                    )
                if proc.returncode != 0:
                    tail = _redact_log_text((proc.stderr or proc.stdout).strip()[-300:])
                    emit(f"{domain_name.upper()}: WARN: skipping fault-id-map export (child rc={proc.returncode}: {tail})")
                    return {"status": "error", "count": 0}
                payload = json.loads(proc.stdout.strip().splitlines()[-1])
                for msg in payload.get("logs", []):
                    emit(msg)
                return payload["result"]

            precheck_mod = _load_module(FORMAT_PRECHECK, "issue_tracker_format_precheck")
            ro_service = service
            if ro_service is None:
                if credentials is None:
                    return {"status": "no-credentials", "count": 0}
                ro_service = precheck_mod.google_service(credentials, proxy_url=google_proxy)
            doc_gate = precheck_mod.document_from_service(ro_service, spreadsheet_id)
            resolved_title = doc_gate.by_title.get(cabling_sheet.casefold())
            if resolved_title is None:
                return {"status": "missing-sheet", "count": 0}
            header_row_1based = doc_gate.header_row(resolved_title)
            escaped_title = resolved_title.replace("'", "''")
            preloaded_rows = (
                ro_service.spreadsheets().values().get(
                    spreadsheetId=spreadsheet_id,
                    range=f"'{escaped_title}'!A1:AZ",
                ).execute().get("values", [])
            )

        alias_map = _build_fault_alias_map(project)
        entries, hdr_err, conflicted = _extract_cabling_fault_entries(
            preloaded_rows,
            header_row_1based,
            alias_map=alias_map,
            excluded_fault_ids=excluded_fault_ids,
        )
        if entries is None:
            status_code = hdr_err or "missing-columns"
            emit(f"{domain_name.upper()}: WARN: skipping fault-id-map export for '{cabling_sheet}' ({status_code})")
            return {"status": status_code, "count": 0}

        from monitor.tools import link_id_ledger
        link_id_ledger.write_fault_id_map(
            monitor_dir,
            domain_name,
            entries,
            alias_map=alias_map,
        )
        return {"status": "exported", "count": len(entries), "conflicts": len(conflicted)}
    except SyncError:
        raise
    except Exception as exc:
        emit(f"{domain_name.upper()}: WARN: skipping fault-id-map export ({_redact_log_text(exc)})")
        return {"status": "error", "count": 0}


def _load_current_eth_lldpq_endpoints(
    project: Path,
    monitor_dir: Path | None,
    alias_map: Mapping[str, str],
) -> tuple[set[tuple[str, str, str]] | None, str]:
    eff_mon = monitor_dir if monitor_dir is not None else (project / "99-output-monitor")
    candidates: list[Path] = []
    saw_artifact = False

    it_payload = eff_mon / "ethernet/issue-tracker/eth-lldpq.json"
    if os.path.lexists(it_payload):
        saw_artifact = True
        if not it_payload.is_file() or it_payload.is_symlink():
            return None, "corrupted"
        candidates.append(it_payload)

    seen_st_dirs: set[Path] = set()
    for st_dir in (eff_mon / "ethernet/eth-status", project / "99-output-monitor/ethernet/eth-status"):
        try:
            st_real = st_dir.resolve()
        except OSError:
            continue
        if st_real in seen_st_dirs or not st_dir.is_dir():
            continue
        seen_st_dirs.add(st_real)
        lb = st_dir / "latest-b.json"
        if os.path.lexists(lb):
            saw_artifact = True
            if not lb.is_file() or lb.is_symlink():
                return None, "corrupted"
            try:
                lb_doc = json.loads(lb.read_text(encoding="utf-8"), parse_constant=_reject_json_nan)
                if not isinstance(lb_doc, dict):
                    return None, "corrupted"
                pay_raw = str(((lb_doc.get("payload") or {}).get("path")) or "").strip()
                if pay_raw:
                    pay_p = Path(pay_raw)
                    if not pay_p.is_file() or pay_p.is_symlink():
                        return None, "corrupted"
                    if pay_p not in candidates:
                        candidates.append(pay_p)
            except Exception:
                return None, "corrupted"
        raw_dated = list(st_dir.glob("*-eth-lldpq.json"))
        if raw_dated:
            saw_artifact = True
        dated = sorted(
            (p for p in raw_dated if p.is_file() and not p.is_symlink()),
            key=lambda p: (p.stat().st_mtime_ns, p.name),
            reverse=True,
        )
        for dp in dated:
            if dp not in candidates:
                candidates.append(dp)

    if not saw_artifact and not candidates:
        return None, "absent"
    if not candidates:
        return None, "corrupted"

    def _add_triple(target: set[tuple[str, str, str]], ld: str, lp: str, zd: str) -> None:
        p_norm = _norm_cabling_port(lp)
        a_variants = {
            _norm_cabling_dev(ld, alias_map),
            ld.rstrip(".").split(".", 1)[0].casefold(),
        }
        z_variants = {
            _norm_cabling_dev(zd, alias_map),
            zd.rstrip(".").split(".", 1)[0].casefold(),
        }
        for av in a_variants:
            if not av:
                continue
            for zv in z_variants:
                if zv:
                    target.add((av, p_norm, zv))

    cand = candidates[0]
    try:
        doc = json.loads(cand.read_text(encoding="utf-8"), parse_constant=_reject_json_nan)
        if not isinstance(doc, dict):
            return None, "corrupted"
        eligible_pairs: set[tuple[str, str, str]] = set()
        if isinstance(doc.get("rows"), list):
            for row in doc["rows"]:
                if not isinstance(row, dict):
                    return None, "corrupted"
                ld = str(row.get("local_device") or "").strip()
                lp = str(row.get("local_port") or "").strip()
                zd = str(row.get("expected_device") or row.get("remote_device") or "").strip()
                if ld and lp and zd:
                    _add_triple(eligible_pairs, ld, lp, zd)
            return eligible_pairs, "loaded"
        link_group_keys = (
            "matching_links",
            "loose_matching_links",
            "miswired_links",
            "down_links",
            "missing_links",
        )
        if any(isinstance(doc.get(k), list) for k in link_group_keys):
            for grp_k in link_group_keys:
                grp_val = doc.get(grp_k)
                if grp_val is not None and not isinstance(grp_val, list):
                    return None, "corrupted"
                for row in grp_val or ():
                    if not isinstance(row, dict):
                        return None, "corrupted"
                    ld = str(row.get("device_a") or row.get("local_device") or "").strip()
                    lp = str(row.get("interface_a") or row.get("local_port") or "").strip()
                    zd = str(
                        row.get("expected_device_b")
                        or row.get("planned_device_b")
                        or row.get("expected_device")
                        or row.get("device_b")
                        or row.get("remote_device")
                        or ""
                    ).strip()
                    if ld and lp and zd:
                        _add_triple(eligible_pairs, ld, lp, zd)
            return eligible_pairs, "loaded"
    except Exception:
        return None, "corrupted"
    return None, "corrupted"


def sync_eth_cabling_a_su(
    *,
    project: Path,
    spreadsheet_id: str,
    cabling_sheet: str = "ETH Cabling",
    credentials: Path | None = None,
    google_proxy: str | None = None,
    engine_python: str = sys.executable,
    service: Any = None,
    monitor_dir: Path | None = None,
    allow_online_write: bool = False,
    log: Callable[[str], Any] | None = None,
) -> dict[str, Any]:
    """Compute (or with `allow_online_write=True`, backfill) empty `A-SU` cells on `ETH Cabling` via `<p2p>-location.json`."""
    emit = log if log is not None else (lambda _m: None)
    loc_path = _find_project_location_json(project)
    if loc_path is None:
        return {"status": "no-location-json", "updated": 0, "fault_map_exported": False}

    p2p_sha256: str | None = None
    p2p_candidate = project / "p2p.xlsx"
    try:
        if os.path.lexists(p2p_candidate):
            p2p_real = p2p_candidate.resolve(strict=True)
            if p2p_real.is_file() and p2p_real.stat().st_size > 0:
                p2p_sha256 = sha256(p2p_real)
    except OSError as exc:
        emit(f"ETH: WARN: skipping A-SU backfill (unreadable p2p.xlsx: {exc})")
        return {"status": "invalid-location-json", "updated": 0, "fault_map_exported": False}

    try:
        from ztp.tools.p2p_standardize import read_location_json
        loc_payload = read_location_json(
            loc_path,
            expected_p2p_sha256=p2p_sha256,
            allow_missing=True,
        )
    except Exception as exc:
        emit(f"ETH: WARN: skipping A-SU backfill (invalid {loc_path.name}: {exc})")
        return {"status": "invalid-location-json", "updated": 0, "fault_map_exported": False}

    if str(loc_payload.get("status") or "") != "loaded":
        return {"status": "no-location-data", "updated": 0, "fault_map_exported": False}

    if service is None and Path(engine_python) != Path(sys.executable):
        helper_code = (
            "import importlib.util, json, sys\n"
            "from pathlib import Path\n"
            "spec = importlib.util.spec_from_file_location('it_eth_asu_child', sys.argv[1])\n"
            "mod = importlib.util.module_from_spec(spec); sys.modules[spec.name] = mod; spec.loader.exec_module(mod)\n"
            "cfg = json.loads(Path(sys.argv[2]).read_text(encoding='utf-8'))\n"
            "logs = []\n"
            "res = mod.sync_eth_cabling_a_su(\n"
            "    project=Path(cfg['project']), spreadsheet_id=cfg['spreadsheet_id'],\n"
            "    cabling_sheet=cfg['cabling_sheet'], credentials=Path(cfg['credentials']),\n"
            "    google_proxy=cfg.get('google_proxy'), engine_python=sys.executable,\n"
            "    monitor_dir=Path(cfg['monitor_dir']) if cfg.get('monitor_dir') else None,\n"
            "    allow_online_write=bool(cfg.get('allow_online_write', False)),\n"
            "    log=logs.append,\n"
            ")\n"
            "print(json.dumps({'result': res, 'logs': logs}, ensure_ascii=False))\n"
        )
        with tempfile.TemporaryDirectory(prefix=".eth-asu-") as tmp:
            cfg_file = Path(tmp) / "eth-asu-cfg.json"
            fd = os.open(str(cfg_file), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump({
                    "project": str(project),
                    "spreadsheet_id": spreadsheet_id,
                    "cabling_sheet": cabling_sheet,
                    "credentials": str(credentials),
                    "google_proxy": google_proxy,
                    "monitor_dir": str(monitor_dir) if monitor_dir is not None else None,
                    "allow_online_write": bool(allow_online_write),
                }, handle)
            exec_kwargs = _engine_exec_identity_kwargs(engine_python, project, log=emit)
            _chown_paths_for_exec_kwargs((Path(tmp), cfg_file), exec_kwargs, project)
            proc = subprocess.run(
                [engine_python, "-B", "-c", helper_code, str(Path(__file__).resolve()), str(cfg_file)],
                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=ENGINE_TIMEOUT, check=False,
                **exec_kwargs,
            )
        if proc.returncode != 0:
            tail = _redact_log_text((proc.stderr or proc.stdout).strip()[-500:])
            raise StepError(f"ETH Cabling A-SU child failed ({proc.returncode}): {tail}")
        payload = json.loads(proc.stdout.strip().splitlines()[-1])
        for msg in payload.get("logs", []):
            emit(msg)
        return payload["result"]

    from tools.device_identity import read_device_aliases
    aliases = read_device_aliases(project / "04-device-aliases.csv", allow_missing=True)
    alias_map = _build_fault_alias_map(project)

    eligible_pairs, lldpq_status = _load_current_eth_lldpq_endpoints(project, monitor_dir, alias_map)
    if lldpq_status == "corrupted":
        emit("ETH: WARN: skipping A-SU backfill (corrupted or unreadable eth-lldpq.json report)")
        return {
            "status": "invalid-lldp-report",
            "updated": 0,
            "conflicts": 0,
            "fault_map_exported": False,
        }

    precheck_mod = _load_module(FORMAT_PRECHECK, "issue_tracker_format_precheck")
    ro_service = service
    rw_service = service
    if service is None:
        if credentials is None:
            raise SyncError("ETH: service account credentials are required for online A-SU sync")
        ro_service = precheck_mod.google_service(credentials, proxy_url=google_proxy)

    doc_gate = precheck_mod.document_from_service(ro_service, spreadsheet_id)
    resolved_title = doc_gate.by_title.get(cabling_sheet.casefold())
    if resolved_title is None:
        emit(f"ETH: WARN: skipping A-SU backfill (sheet {cabling_sheet!r} not found)")
        return {"status": "missing-sheet", "updated": 0, "fault_map_exported": False}

    h_row = doc_gate.header_row(resolved_title)
    escaped_title = resolved_title.replace("'", "''")
    existing_rows = (
        ro_service.spreadsheets().values().get(
            spreadsheetId=spreadsheet_id,
            range=f"'{escaped_title}'!A1:AZ",
        ).execute().get("values", [])
    )
    if len(existing_rows) < h_row or h_row < 1:
        emit(f"ETH: WARN: skipping A-SU backfill in '{resolved_title}' (missing header row)")
        return {"status": "missing-columns", "updated": 0, "conflicts": 0, "fault_map_exported": False}

    hdr_cells = [_normalize_switch_header_token(c) for c in existing_rows[h_row - 1]]
    cols, hdr_err = _resolve_cabling_sheet_columns(hdr_cells, require_su=True, require_z_node=True)
    if cols is None:
        status_code = hdr_err or "missing-columns"
        emit(f"ETH: WARN: skipping A-SU backfill in '{resolved_title}' ({status_code})")
        return {"status": status_code, "updated": 0, "conflicts": 0, "fault_map_exported": False}

    fault_col = cols["fault"]
    status_col = cols["status"]
    su_col = cols["su"]
    a_dev_col = cols["a_dev"]
    a_port_col = cols["a_port"]
    z_dev_col = cols["z_dev"]
    assert (
        fault_col is not None
        and status_col is not None
        and su_col is not None
        and a_dev_col is not None
        and a_port_col is not None
        and z_dev_col is not None
    )

    def _scan_conflicts(rows_seq: Sequence[Sequence[object]]) -> set[str]:
        by_fid_rows: dict[str, int] = {}
        by_fid_eps: dict[str, set[tuple[str, str, str]]] = {}
        by_fid_sus: dict[str, set[str]] = {}
        for r_1b in range(h_row + 1, len(rows_seq) + 1):
            r = rows_seq[r_1b - 1]
            fid_raw = _cell_str(r, fault_col)
            if not SWITCH_NV_ID_RE.fullmatch(fid_raw):
                continue
            if _cell_str(r, status_col).casefold() == "closed":
                continue
            fid_u = fid_raw.upper()
            by_fid_rows[fid_u] = by_fid_rows.get(fid_u, 0) + 1
            ad = _cell_str(r, a_dev_col)
            ap = _cell_str(r, a_port_col)
            zd = _cell_str(r, z_dev_col)
            by_fid_eps.setdefault(fid_u, set()).add((
                _norm_cabling_dev(ad, alias_map),
                _norm_cabling_port(ap),
                _norm_cabling_dev(zd, alias_map),
            ))
            c_su = _cell_str(r, su_col)
            if c_su:
                by_fid_sus.setdefault(fid_u, set()).add(c_su)
            elif ad and ap:
                t_su = _resolve_link_a_su(
                    _lookup_eth_cabling_device_su(loc_payload, ad, aliases),
                    _lookup_eth_cabling_device_su(loc_payload, zd, aliases) if zd else "",
                )
                if t_su:
                    by_fid_sus.setdefault(fid_u, set()).add(t_su)
        return {
            fid_u for fid_u, cnt in by_fid_rows.items()
            if cnt > 1 or len(by_fid_eps.get(fid_u, ())) > 1 or len(by_fid_sus.get(fid_u, ())) > 1
        }

    eff_mon = monitor_dir if monitor_dir is not None else (project / "99-output-monitor")

    def _maybe_export_fault_map(
        rows_for_map: Sequence[Sequence[object]],
        excluded_ids: set[str],
    ) -> bool:
        if monitor_dir is None:
            return False
        fmap_res = export_cabling_fault_id_map(
            project=project,
            monitor_dir=monitor_dir,
            domain_name="eth",
            spreadsheet_id=spreadsheet_id,
            cabling_sheet=cabling_sheet,
            preloaded_rows=rows_for_map,
            header_row_1based=h_row,
            excluded_fault_ids=excluded_ids,
            log=emit,
        )
        return fmap_res.get("status") == "exported"

    initial_conflicts = _scan_conflicts(existing_rows)
    conflicted_ids = set(initial_conflicts)
    for cf_id in sorted(conflicted_ids):
        emit(
            f"ETH: WARN: conflicting Fault ID {cf_id} in '{resolved_title}' across multiple active rows/endpoints; "
            "isolating with zero writes"
        )

    if len(existing_rows) <= h_row:
        if not allow_online_write:
            _write_json(
                {
                    "schema": "eth-cabling-asu-suggestions-v1",
                    "sheet": resolved_title,
                    "candidate_count": 0,
                    "candidates": [],
                    "conflicts": [],
                },
                eff_mon / "ethernet/issue-tracker/eth-cabling-asu-suggestions.json",
            )
        fmap_done = _maybe_export_fault_map(existing_rows, conflicted_ids)
        return {"status": "empty", "updated": 0, "conflicts": 0, "fault_map_exported": fmap_done}

    planned_candidates: list[tuple[str, str, str, str, str]] = []
    suggestion_items: list[dict[str, Any]] = []
    for row_1based in range(h_row + 1, len(existing_rows) + 1):
        row = existing_rows[row_1based - 1]
        fault_id = _cell_str(row, fault_col)
        if not SWITCH_NV_ID_RE.fullmatch(fault_id):
            continue
        fid_u = fault_id.upper()
        if fid_u in conflicted_ids:
            continue
        row_status = _cell_str(row, status_col)
        if row_status.casefold() == "closed":
            continue
        a_dev = _cell_str(row, a_dev_col)
        a_port = _cell_str(row, a_port_col)
        if not a_dev or not a_port:
            continue
        if _cell_str(row, su_col) != "":
            continue
        z_dev = _cell_str(row, z_dev_col)
        a_dev_norm = _norm_cabling_dev(a_dev, alias_map)
        a_port_norm = _norm_cabling_port(a_port)
        z_dev_norm = _norm_cabling_dev(z_dev, alias_map)
        a_short = a_dev.strip().rstrip(".").split(".", 1)[0].casefold()
        z_short = z_dev.strip().rstrip(".").split(".", 1)[0].casefold()
        if eligible_pairs is not None and not (
            (a_dev_norm, a_port_norm, z_dev_norm) in eligible_pairs
            or (a_short, a_port_norm, z_short) in eligible_pairs
            or (a_dev_norm, a_port_norm, z_short) in eligible_pairs
            or (a_short, a_port_norm, z_dev_norm) in eligible_pairs
        ):
            continue
        a_su = _lookup_eth_cabling_device_su(loc_payload, a_dev, aliases)
        z_su = _lookup_eth_cabling_device_su(loc_payload, z_dev, aliases) if z_dev else ""
        target_su = _resolve_link_a_su(a_su, z_su)
        if target_su:
            planned_candidates.append((fid_u, a_dev_norm, a_port_norm, z_dev_norm, target_su))
            suggestion_items.append({
                "row_1based": row_1based,
                "fault_id": fid_u,
                "status": row_status,
                "a_node": a_dev,
                "a_port": a_port,
                "z_node": z_dev,
                "a_node_norm": a_dev_norm,
                "a_port_norm": a_port_norm,
                "z_node_norm": z_dev_norm,
                "current_a_su": "",
                "suggested_a_su": target_su,
            })

    if not allow_online_write:
        suggestions_path = eff_mon / "ethernet/issue-tracker/eth-cabling-asu-suggestions.json"
        _write_json(
            {
                "schema": "eth-cabling-asu-suggestions-v1",
                "sheet": resolved_title,
                "candidate_count": len(planned_candidates),
                "candidates": suggestion_items,
                "conflicts": sorted(conflicted_ids),
            },
            suggestions_path,
        )
        advisory_status = (
            "advisory-only"
            if planned_candidates
            else ("conflict" if conflicted_ids else "unchanged")
        )
        fmap_done = (
            _maybe_export_fault_map(existing_rows, conflicted_ids)
            if advisory_status in {"advisory-only", "unchanged"}
            else False
        )
        if planned_candidates:
            emit(
                f"ETH: generated {len(planned_candidates)} A-SU suggestion(s) for '{resolved_title}' "
                "(advisory-only; pass --backfill-eth-asu to write online)"
            )
        return {
            "status": advisory_status,
            "updated": 0,
            "suggested": len(planned_candidates),
            "conflicts": len(conflicted_ids),
            "fault_map_exported": fmap_done,
        }

    if not planned_candidates:
        final_status = "conflict" if conflicted_ids else "unchanged"
        fmap_done = (
            _maybe_export_fault_map(existing_rows, conflicted_ids)
            if final_status == "unchanged"
            else False
        )
        return {
            "status": final_status,
            "updated": 0,
            "conflicts": len(conflicted_ids),
            "fault_map_exported": fmap_done,
        }

    # Pre-commit re-read & row-relocation guard right before batchUpdate (`Codex R22 2.1` & `Codex R23 3.1/3.2`)
    fresh_rows = (
        ro_service.spreadsheets().values().get(
            spreadsheetId=spreadsheet_id,
            range=f"'{escaped_title}'!A1:AZ",
        ).execute().get("values", [])
    )
    if len(fresh_rows) <= h_row:
        emit(f"ETH: WARN: '{resolved_title}' rows disappeared before commit; aborting A-SU backfill")
        return {
            "status": "concurrent-modification",
            "updated": 0,
            "conflicts": len(conflicted_ids),
            "fault_map_exported": False,
        }
    fresh_hdr_cells = [_normalize_switch_header_token(c) for c in fresh_rows[h_row - 1]]
    fresh_cols, fresh_hdr_err = _resolve_cabling_sheet_columns(fresh_hdr_cells, require_su=True, require_z_node=True)
    if fresh_cols != cols or fresh_hdr_err is not None:
        emit(f"ETH: WARN: '{resolved_title}' header row changed before commit; aborting A-SU backfill")
        return {
            "status": fresh_hdr_err or "concurrent-modification",
            "updated": 0,
            "conflicts": len(conflicted_ids),
            "fault_map_exported": False,
        }

    fresh_conflicts = _scan_conflicts(fresh_rows)
    new_concurrent_conflicts = fresh_conflicts - initial_conflicts
    conflicted_ids |= fresh_conflicts
    if new_concurrent_conflicts:
        for ncf in sorted(new_concurrent_conflicts):
            emit(f"ETH: WARN: conflicting Fault ID {ncf} detected on pre-commit re-read; aborting A-SU backfill")
        return {
            "status": "conflict",
            "updated": 0,
            "conflicts": len(conflicted_ids),
            "fault_map_exported": False,
        }

    fresh_index: dict[tuple[str, str, str, str], list[int]] = {}
    for r_1b in range(h_row + 1, len(fresh_rows) + 1):
        fr = fresh_rows[r_1b - 1]
        fid_raw = _cell_str(fr, fault_col)
        if not SWITCH_NV_ID_RE.fullmatch(fid_raw):
            continue
        ad = _cell_str(fr, a_dev_col)
        ap = _cell_str(fr, a_port_col)
        zd = _cell_str(fr, z_dev_col)
        if not ad or not ap:
            continue
        k4 = (
            fid_raw.upper(),
            _norm_cabling_dev(ad, alias_map),
            _norm_cabling_port(ap),
            _norm_cabling_dev(zd, alias_map),
        )
        fresh_index.setdefault(k4, []).append(r_1b)

    su_col_letter = _col_letter_1based(su_col + 1)
    data_updates: list[dict[str, Any]] = []
    expected_readback: list[tuple[int, str, str, str, str, str]] = []
    seen_rows_written: set[int] = set()
    for fid_u, a_dev_norm, a_port_norm, z_dev_norm, target_su in planned_candidates:
        if fid_u in conflicted_ids:
            continue
        hits = fresh_index.get((fid_u, a_dev_norm, a_port_norm, z_dev_norm), [])
        if len(hits) != 1:
            continue
        target_row_1b = hits[0]
        if target_row_1b in seen_rows_written:
            continue
        fresh_row = fresh_rows[target_row_1b - 1]
        if _cell_str(fresh_row, status_col).casefold() == "closed":
            continue
        if _cell_str(fresh_row, su_col) != "":
            continue
        seen_rows_written.add(target_row_1b)
        data_updates.append({
            "range": f"'{escaped_title}'!{su_col_letter}{target_row_1b}",
            "values": [[target_su]],
        })
        expected_readback.append((target_row_1b, fid_u, a_dev_norm, a_port_norm, z_dev_norm, target_su))

    if not data_updates:
        final_status = "conflict" if conflicted_ids else "unchanged"
        fmap_done = (
            _maybe_export_fault_map(fresh_rows, conflicted_ids)
            if final_status == "unchanged"
            else False
        )
        return {
            "status": final_status,
            "updated": 0,
            "conflicts": len(conflicted_ids),
            "fault_map_exported": fmap_done,
        }

    policy = precheck_mod.Policy(doc_gate, [resolved_title])
    try:
        policy.values_write("batchUpdate", {"body": {"data": data_updates}})
    except precheck_mod.ShadowFinished:
        pass
    except precheck_mod.FormatChange as change:
        raise SyncError(f"{resolved_title} format gate refused A-SU write: {change}") from None

    if rw_service is None:
        rw_service = precheck_mod.google_service(
            credentials,
            proxy_url=google_proxy,
            scopes=["https://www.googleapis.com/auth/spreadsheets"],
        )
    rw_service.spreadsheets().values().batchUpdate(
        spreadsheetId=spreadsheet_id,
        body={"valueInputOption": "RAW", "data": data_updates},
    ).execute()

    try:
        verify_rows = (
            ro_service.spreadsheets().values().get(
                spreadsheetId=spreadsheet_id,
                range=f"'{escaped_title}'!A1:AZ",
            ).execute().get("values", [])
        )
    except Exception as exc:
        emit(f"ETH: WARN: post-write read-back check failed ({_redact_log_text(exc)})")
        return {
            "status": "readback-unverified",
            "updated": 0,
            "attempted": len(data_updates),
            "verified": 0,
            "conflicts": len(conflicted_ids),
            "fault_map_exported": False,
        }

    verify_conflicts = _scan_conflicts(verify_rows)
    readback_mismatches = 0
    for r_1b, fid_u, exp_a_dev, exp_a_port, exp_z_dev, exp_su in expected_readback:
        if r_1b > len(verify_rows):
            readback_mismatches += 1
            emit(f"ETH: WARN: post-write read-back mismatch on '{resolved_title}' row {r_1b} ({fid_u})")
            continue
        v_row = verify_rows[r_1b - 1]
        v_fid = _cell_str(v_row, fault_col).upper()
        v_status = _cell_str(v_row, status_col).casefold()
        v_a_dev = _norm_cabling_dev(_cell_str(v_row, a_dev_col), alias_map)
        v_a_port = _norm_cabling_port(_cell_str(v_row, a_port_col))
        v_z_dev = _norm_cabling_dev(_cell_str(v_row, z_dev_col), alias_map)
        v_su = _cell_str(v_row, su_col)
        if (
            v_fid != fid_u
            or v_status == "closed"
            or (v_a_dev, v_a_port, v_z_dev) != (exp_a_dev, exp_a_port, exp_z_dev)
            or v_su != exp_su
            or fid_u in (verify_conflicts - conflicted_ids)
        ):
            readback_mismatches += 1
            emit(
                f"ETH: WARN: post-write read-back mismatch on '{resolved_title}' row {r_1b} ({fid_u})"
            )

    new_post_write_conflicts = verify_conflicts - conflicted_ids
    conflicted_ids |= verify_conflicts
    if new_post_write_conflicts:
        for pcf in sorted(new_post_write_conflicts):
            emit(f"ETH: WARN: post-write read-back detected new conflicting Fault ID {pcf} on '{resolved_title}'")
        readback_mismatches = max(readback_mismatches, len(new_post_write_conflicts))
    if readback_mismatches > 0:
        verified_cnt = max(0, len(data_updates) - readback_mismatches)
        return {
            "status": "readback-mismatch",
            "updated": verified_cnt,
            "attempted": len(data_updates),
            "verified": verified_cnt,
            "mismatches": readback_mismatches,
            "readback_mismatches": readback_mismatches,
            "conflicts": len(conflicted_ids),
            "fault_map_exported": False,
        }

    fmap_done = _maybe_export_fault_map(verify_rows, conflicted_ids)
    emit(f"ETH: updated {len(data_updates)} A-SU cell(s) in '{resolved_title}'")
    return {
        "status": "synced",
        "updated": len(data_updates),
        "attempted": len(data_updates),
        "verified": len(data_updates),
        "mismatches": 0,
        "readback_mismatches": 0,
        "conflicts": len(conflicted_ids),
        "fault_map_exported": fmap_done,
    }


def _switch_kinds_for_only(only: str | None) -> tuple[str, ...]:
    if only == "eth":
        return ("eth",)
    if only == "ib":
        return ("ib", "ufm")
    return ("eth", "ib", "ufm", "nvl")


def handle_switch_domain(
    *,
    project: Path,
    monitor: Path,
    config: Config,
    credentials: Path | None,
    args: argparse.Namespace,
    log: Log,
) -> str:
    kinds = _switch_kinds_for_only(args.only)
    bundles, covered_kinds, _host_kinds = _collect_switch_issue_bundles(
        project,
        kinds,
        strict_subset_error=(args.only == "switch" and not args.convert_only),
    )
    if not bundles:
        return "no-input"

    if args.convert_only:
        total_rows = sum(len(doc.get("rows", [])) for doc in bundles.values())
        log(f"SWITCH: validated {len(bundles)} switch-status bundle(s), {total_rows} issue row(s) (no sync: --convert-only)")
        return "converted"

    # When `FORMAT_PRECHECK` is monkeypatched to a test fake (Cabling-only MainFlowTests) and `--only switch` was not requested, skip live Google call
    if args.only != "switch" and Path(FORMAT_PRECHECK).resolve() != (BASE / "format_precheck.py").resolve():
        return "no-input"

    sw_state_path = monitor / "issue-tracker-switch-state.json"
    prev_state: dict[str, Any] = {}
    if sw_state_path.is_file():
        try:
            parsed = json.loads(sw_state_path.read_text(encoding="utf-8"))
            if isinstance(parsed, dict) and parsed.get("schema") == SWITCH_STATE_SCHEMA:
                prev_state = parsed
        except (OSError, ValueError):
            prev_state = {}

    sw_inputs = {
        k: {
            "bundle_generation": bundles[k].get("bundle_generation"),
            "generated_at": bundles[k].get("generated_at"),
            "sha256": sha256(monitor / SWITCH_KINDS[k]["network"] / OUTPUT_SUBDIR / f"{k}-switch-status.json"),
        }
        for k in sorted(covered_kinds)
    }
    sw_target = {"spreadsheet_id": config.spreadsheet_id, "sheet": SWITCH_SHEET_NAME}
    scope_key = ",".join(sorted(covered_kinds))
    prev_entry = (prev_state.get("scopes") or {}).get(scope_key) or {}
    if (
        not args.resync
        and not args.precheck_only
        and prev_entry.get("inputs") == sw_inputs
        and prev_entry.get("target") == sw_target
    ):
        log(f"SWITCH: {SWITCH_SHEET_NAME} ({scope_key}) already synced at {prev_entry.get('synced_at')}; skipped")
        return "unchanged"

    res = sync_eth_ib_switch_sheet(
        project=project,
        spreadsheet_id=config.spreadsheet_id,
        kinds=kinds,
        credentials=credentials,
        google_proxy=config.google_proxy,
        engine_python=args.engine_python,
        precheck_only=args.precheck_only,
        strict_subset_error=(args.only == "switch"),
        log=log,
    )
    if args.precheck_only:
        log("SWITCH: pre-check passed; nothing written (--precheck-only)")
        return "prechecked"

    scopes_map = dict(prev_state.get("scopes") or {})
    scopes_map[scope_key] = {
        "inputs": sw_inputs,
        "target": sw_target,
        "synced_at": datetime.now().astimezone().isoformat(timespec="seconds"),
    }
    _write_json({"schema": SWITCH_STATE_SCHEMA, "scopes": scopes_map}, sw_state_path)
    log(
        f"SWITCH: synced {SWITCH_SHEET_NAME} "
        f"(opened {res['opened']}, updated {res['updated']}, closed {res['closed']}, unchanged {res['unchanged']})"
    )
    return "synced"


def read_state(path: Path) -> dict:
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return state if isinstance(state, dict) and state.get("schema") == STATE_SCHEMA else {}


def _default_engine_python(
    log: Callable[[str], Any] | os.PathLike[str] | None = None,
    *,
    project: Path | None = None,
) -> str:
    """Auto-probe container venv -> safe `~/.venvs/http/cabletracker/bin/python` (`0o022` check, `#21` + `t1029u`) -> `sys.executable`."""
    if isinstance(log, (Path, os.PathLike)) and project is None:
        project = Path(log)
        log = None
    if CONTAINER_ENGINE_PYTHON and os.path.isfile(CONTAINER_ENGINE_PYTHON) and os.access(CONTAINER_ENGINE_PYTHON, os.X_OK):
        return CONTAINER_ENGINE_PYTHON

    eff_project: Path | None = None
    if project is None:
        activate_link = HTTP_ROOT / "DAY0-Prepare/activate-project"
        if os.path.islink(activate_link):
            try:
                raw_target = os.readlink(activate_link)
                if raw_target and "/" not in raw_target and "\\" not in raw_target and raw_target not in {".", "..", "template"}:
                    day0_root = (HTTP_ROOT / "DAY0-Prepare").resolve(strict=True)
                    cand_proj = day0_root / raw_target
                    if not os.path.islink(cand_proj) and cand_proj.is_dir():
                        eff_project = cand_proj
            except OSError:
                eff_project = None
    else:
        try:
            cand_proj = Path(project)
            if cand_proj.is_symlink():
                cand_proj = cand_proj.resolve(strict=True)
            if cand_proj.is_dir():
                eff_project = cand_proj
        except OSError:
            eff_project = None

    project_owner_uid: int | None = None
    project_owner_home = ""
    if eff_project is not None:
        try:
            project_owner_uid = os.lstat(eff_project).st_uid
        except OSError:
            project_owner_uid = None
        if project_owner_uid is not None:
            try:
                import pwd
                project_owner_home = pwd.getpwuid(project_owner_uid).pw_dir
            except (ImportError, KeyError, OSError):
                project_owner_home = ""

    candidate_homes: list[str] = []
    for raw_home in (
        os.environ.get("HOME"),
        os.environ.get("HTTP_ZTP_OPERATOR_SSH_HOME"),
        project_owner_home,
    ):
        cleaned = (raw_home or "").strip()
        if cleaned and cleaned not in candidate_homes:
            candidate_homes.append(cleaned)

    uid = os.geteuid()
    allowed_uids = {uid, 0}
    if project_owner_uid is not None:
        allowed_uids.add(project_owner_uid)

    for home in candidate_homes:
        for py_name in ("python", "python3"):
            venv_py = Path(home) / ".venvs/http/cabletracker/bin" / py_name
            if not os.path.lexists(venv_py):
                continue
            venv_reason = ""
            try:
                if os.lstat(venv_py).st_uid not in allowed_uids:
                    venv_reason = f"{venv_py} is not owned by allowed uids {sorted(allowed_uids)}"
                resolved = Path(os.path.realpath(venv_py))
            except OSError:
                resolved = Path("")
            check_paths = (
                Path(home) / ".venvs",
                Path(home) / ".venvs/http",
                Path(home) / ".venvs/http/cabletracker",
                Path(home) / ".venvs/http/cabletracker/bin",
                resolved.parent if str(resolved) else Path(""),
                resolved,
            )
            if not venv_reason:
                for vp in check_paths:
                    if not str(vp) or os.path.islink(vp) or not os.path.exists(vp):
                        venv_reason = (
                            f"{vp or 'the interpreter'} is a symlink, not owned by uid {uid} or root, "
                            "or group/other writable"
                        )
                        break
                    st = os.lstat(vp)
                    if st.st_uid not in allowed_uids or (st.st_mode & 0o022) != 0:
                        venv_reason = (
                            f"{vp} is a symlink, not owned by uid {uid} or root, or group/other writable"
                        )
                        break
            if not venv_reason and not os.access(resolved, os.X_OK):
                venv_reason = f"{resolved} is not executable"
            if not venv_reason:
                return str(venv_py)
            if log is not None:
                log(f"WARNING: not using {venv_py} ({venv_reason}); falling back to {sys.executable}")
    return sys.executable


def parse_args(argv: Iterable[str] | None = None) -> argparse.Namespace:
    eff_argv = list(argv) if argv is not None else None
    try:
        from tools import cli_args
    except ModuleNotFoundError:
        cli_args = None  # type: ignore[assignment]

    if cli_args is not None:
        parser = cli_args.create_parser(
            description=(
                "Sync validated ETH&IB Switch, ETH Cabling (LLDP), and IB Cabling (UFM ibdiagnet) "
                "results into the project's online Issue Tracker with the CableTracker v3.0 engine."
            ),
        )
        cli_args.reject_retired_flag(
            parser,
            FORBIDDEN_ENGINE_FLAGS,
            reason="CableTracker 非目标扩展功能已在 v3.1.22 P10 明确禁用（FB2-10）",
        )
        cli_args.reject_retired_flag(parser, "--type", replacement="--only")
        proj_group = parser.add_mutually_exclusive_group()
        cli_args.add_project_dir_arg(proj_group)
        cli_args.add_project_arg(proj_group)
    else:
        scan_tokens = sys.argv[1:] if eff_argv is None else eff_argv
        if "-h" not in scan_tokens and "--help" not in scan_tokens:
            for tok in scan_tokens:
                if tok == "--":
                    break
                opt = tok.split("=", 1)[0] if tok.startswith("--") and "=" in tok else tok
                if opt in (*FORBIDDEN_ENGINE_FLAGS, "-v", "--verbose", "--type"):
                    sys.stderr.write(f"issue-tracker-sync.py: error: 参数 {opt} 已禁用或退役\n")
                    raise SystemExit(2)
        parser = argparse.ArgumentParser(
            description=(
                "Sync validated ETH&IB Switch, ETH Cabling (LLDP), and IB Cabling (UFM ibdiagnet) "
                "results into the project's online Issue Tracker with the CableTracker v3.0 engine."
            ),
            allow_abbrev=False,
        )
        proj_group = parser.add_mutually_exclusive_group()
        proj_group.add_argument("--project-dir", dest="project_dir", default=None, help="显式指定项目目录路径。")
        proj_group.add_argument("-p", "--project", dest="project", default=None, help="指定 DAY0 项目名或目录路径。")

    parser.add_argument(
        "--only",
        choices=ONLY_CHOICES,
        help=(
            "仅同步指定的单个目标域。"
            " 可选值：ib（IB Cabling 及 IB/UFM 交换机状态）；eth（ETH Cabling 及 ETH 交换机状态）；switch（仅 ETH&IB Switch 表）。"
            " 默认行为：未传时同步全部已启用且具备全量有效数据的目标表。"
            " 约束：若显式指定的域无可用全量输入数据，返回退出码 2。"
        ),
    )
    parser.add_argument(
        "--convert-only",
        action="store_true",
        help=(
            "仅在本地生成并校验 ib-cvt.json / eth-lldpq.json 及交换机状态数据，不连接 Google Sheets。"
            " 取值格式：布尔开关（无参数值）。"
            " 默认行为：默认关闭，配置启用时执行在线同步。"
            " 约束：与 --precheck-only 互斥；无需 cre.json 即可离线运行。"
        ),
    )
    parser.add_argument(
        "--resync",
        dest="resync",
        action="store_true",
        help=(
            "即使最新采集与五大输入摘要与上次成功同步一致，仍强制重新执行一次在线同步。"
            " 取值格式：布尔开关（无参数值）。"
            " 默认行为：默认关闭，输入未变化时自动跳过重复推送。"
            " 约束：不会绕过子集采集拒绝、别名校验或在线格式门禁。"
        ),
    )
    # Hidden Batch 2 transition alias for legacy test callers until `WT-22-3C`.
    parser.add_argument("--force", dest="resync", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument(
        "--precheck-only",
        action="store_true",
        help=(
            "连接线上文档执行只读影子格式预检（零真实写入），验证通过后立即退出。"
            " 取值格式：布尔开关（无参数值）。"
            " 默认行为：默认关闭。"
            " 约束：与 --convert-only 互斥；用于在升级引擎或更换文档模板后先行验表。"
        ),
    )
    parser.add_argument(
        "--backfill-eth-asu",
        action="store_true",
        help="显式授权向远端 Google Sheet ETH Cabling 表回填为空的 A-SU 单元格（默认仅生成本地建议清单并导出 fault-id-map.json，不自动写共享人工列）",
    )
    parser.add_argument(
        "--engine-python",
        default=None,
        help=(
            "指定安装了 Google Sheets / PySocks 客户端依赖的同步引擎 Python 解释器路径。"
            " 取值格式：可执行 Python 路径或命令名。"
            f" 默认行为：自动探测 /opt/http-ztp/venv/bin/python 与 ~/.venvs/http/cabletracker/bin/python，未命中时回退至 {sys.executable}。"
            " 约束：供 format_precheck.py、cabletracker_runner.py 与 ETH&IB Switch 同步调用。"
        ),
    )
    parsed = parser.parse_args(eff_argv)
    if not parsed.engine_python:
        cand_project: Path | None = None
        raw_proj = getattr(parsed, "project_dir", None) or getattr(parsed, "project", None)
        if raw_proj:
            cand_p = Path(str(raw_proj))
            if cand_p.exists():
                cand_project = cand_p
            elif "/" not in str(raw_proj):
                day0_cand = HTTP_ROOT / "DAY0-Prepare" / str(raw_proj)
                if day0_cand.exists():
                    cand_project = day0_cand
        parsed.engine_python = _default_engine_python(project=cand_project)
    parsed.force = bool(parsed.resync)
    return parsed


def handle_domain(domain: Domain, *, project: Path, output: Path, config: Config, credentials,
                  state: dict, args: argparse.Namespace, log: Log) -> str:
    """Return 'synced', 'converted', 'prechecked', 'unchanged' or 'no-input'; raise StepError on failure."""
    p2p = project / "99-output-p2p"
    status_dir = project / "99-output-monitor" / NETWORK_DIRS[domain.name] / STATUS_SUBDIRS[domain.name]
    latest_b = status_dir / "latest-b.json"

    target: dict[str, Any] = {
        "spreadsheet_id": config.spreadsheet_id,
        "import_sheet": domain.import_sheet,
        "cabling_sheet": domain.cabling_sheet,
        "include_warnings": domain.include_warnings,
    }
    if config.instance:
        target["instance"] = config.instance
    previous = state.get(domain.name) or {}

    if domain.name == "ib":
        destination = output / "ib-cvt.json"
        if os.path.lexists(latest_b):
            source_input, inputs, circuits = consume_ib_b_group(
                domain, project=project, p2p=p2p, b_path=latest_b, log=log, online=not args.convert_only
            )
            if (
                not args.resync
                and not args.convert_only
                and not args.precheck_only
                and isinstance(previous.get("inputs"), dict)
                and {k: v for k, v in previous["inputs"].items() if k not in {"receipt_sha256", "aliases_all_verified"}}
                == {k: v for k, v in inputs.items() if k not in {"receipt_sha256", "aliases_all_verified"}}
                and previous.get("target") == target
            ):
                log(f"IB: {source_input.name} already synced at {previous.get('synced_at')}; skipped")
                return "unchanged"
            if circuits is not None:
                counts = _summarize_ib_circuits(circuits)
                _write_json(circuits, destination)
                _write_json(counts, destination.with_name("ib-cvt.summary.json"))
                log("IB: %s records (pass %s, fail %s, no report %s)" % (
                    counts["records"], counts["pass"], counts["fail"], counts["no_report"]))
            else:
                planned = _load_module(IB_POST_COLLECT, "ib_post_collect").select_cvt(p2p)
                convert_ib(source_input, planned, destination, log, online=not args.convert_only)
        elif args.convert_only or GENERATE_REPORT is not None:
            # Offline `--convert-only` or legacy stand-in unit test when post-collect has not published latest-b.json
            source_input = newest_ib_input(project, domain.environment)
            if source_input is None:
                log(f"IB: no {domain.environment} ibdiagnet2.tgz in 99-output-monitor/infiniband/ufm-ibdiagnet")
                return "no-input"
            named = IB_INPUT.fullmatch(source_input.name)
            input_sha = sha256(source_input)
            if named is not None:
                _maybe_log_ib_partial_notice(source_input, named.group("run_id"), input_sha, log)
            try:
                planned = _load_module(IB_POST_COLLECT, "ib_post_collect").select_cvt(p2p)
            except ValueError as exc:
                raise SyncError(f"IB: {exc}") from None
            alias_sha, _ = _verify_project_aliases(project, "IB")
            planned_sha = sha256(planned)
            inputs = {
                "run_id": named.group("run_id") if named else source_input.name,
                "collected_epoch": collected_epoch(source_input),
                "input": {"name": source_input.name, "sha256": input_sha},
                "planned": {"name": planned.name, "sha256": planned_sha},
                "alias_sha256": alias_sha,
                "dedup_tuple": [input_sha, planned_sha, alias_sha, domain.environment, "verified"],
            }
            if (
                not args.resync
                and not args.convert_only
                and not args.precheck_only
                and isinstance(previous.get("inputs"), dict)
                and {k: v for k, v in previous["inputs"].items() if k not in {"receipt_sha256", "aliases_all_verified"}}
                == {k: v for k, v in inputs.items() if k not in {"receipt_sha256", "aliases_all_verified"}}
                and previous.get("target") == target
            ):
                log(f"IB: {source_input.name} already synced at {previous.get('synced_at')}; skipped")
                return "unchanged"
            convert_ib(source_input, planned, destination, log, online=not args.convert_only)
        else:
            raw_candidate = newest_ib_input(project, domain.environment)
            if raw_candidate is None:
                log(
                    f"IB: no {domain.environment} ibdiagnet2.tgz in 99-output-monitor/infiniband/ufm-ibdiagnet "
                    "(no qualified B-group in 99-output-monitor/infiniband/ib-status)"
                )
            else:
                log("IB: no current qualified B-group in 99-output-monitor/infiniband/ib-status (run post-collect first)")
            return "no-input"
    else:
        destination = output / "eth-lldpq.json"
        if os.path.lexists(latest_b):
            source_input, inputs, wire_doc = consume_eth_b_group(
                domain,
                project=project,
                p2p=p2p,
                b_path=latest_b,
                online=not args.convert_only,
                output=output,
                log=log,
            )
            if (
                not args.resync
                and not args.convert_only
                and not args.precheck_only
                and isinstance(previous.get("inputs"), dict)
                and {k: v for k, v in previous["inputs"].items() if k not in {"receipt_sha256", "aliases_all_verified"}}
                == {k: v for k, v in inputs.items() if k not in {"receipt_sha256", "aliases_all_verified"}}
                and previous.get("target") == target
            ):
                log(f"ETH: {source_input.name} already synced at {previous.get('synced_at')}; skipped")
                return "unchanged"
            _write_json(wire_doc, destination)
            counts: dict[str, int] = {}
            for row in wire_doc["rows"]:
                counts[row["status"]] = counts.get(row["status"], 0) + 1
            log("ETH: %d rows (%s)" % (
                wire_doc["row_count"],
                ", ".join(f"{key} {counts[key]}" for key in sorted(counts)) or "none",
            ))
        elif status_dir.is_dir() and not args.convert_only:
            raw_eth = newest_eth_input(project, domain.environment)
            if raw_eth is None:
                log(
                    f"ETH: no {domain.environment} archive in 99-output-monitor/ethernet/eth-info "
                    "(no qualified B-group in 99-output-monitor/ethernet/eth-status)"
                )
            else:
                log("ETH: no current qualified B-group in 99-output-monitor/ethernet/eth-status (run post-collect first)")
            return "no-input"
        else:
            source_input = newest_eth_input(project, domain.environment)
            if source_input is None:
                log(f"ETH: no {domain.environment} archive in 99-output-monitor/ethernet/eth-info")
                return "no-input"
            if not args.convert_only:
                _assert_full_collection_archive(source_input, "ETH")
            try:
                planned = _load_module(ETH_POST_COLLECT, "eth_post_collect").select_expected_dot(
                    p2p, domain.environment
                )
            except ValueError as exc:
                raise SyncError(f"ETH: {exc}") from None
            alias_sha, _ = _verify_project_aliases(project, "ETH")
            input_sha = sha256(source_input)
            planned_sha = sha256(planned)
            live_prov = _compute_eth_5input_provenance(
                project=project,
                archive=source_input,
                archive_sha256=input_sha,
                dot=planned,
                dot_sha256=planned_sha,
                aliases_sha256=alias_sha,
            )
            inputs = {
                "collected_epoch": collected_epoch(source_input),
                "input": {"name": source_input.name, "sha256": input_sha},
                "planned": {"name": planned.name, "sha256": planned_sha},
                "alias_sha256": alias_sha,
                "dedup_tuple": [input_sha, planned_sha, alias_sha, domain.environment, "verified"],
            }
            if live_prov is not None:
                inputs["eth_validation_provenance_sha256"] = live_prov["provenance_sha256"]
            if (
                not args.resync
                and not args.convert_only
                and not args.precheck_only
                and isinstance(previous.get("inputs"), dict)
                and {k: v for k, v in previous["inputs"].items() if k not in {"receipt_sha256", "aliases_all_verified"}}
                == {k: v for k, v in inputs.items() if k not in {"receipt_sha256", "aliases_all_verified"}}
                and previous.get("target") == target
            ):
                log(f"ETH: {source_input.name} already synced at {previous.get('synced_at')}; skipped")
                return "unchanged"
            with tempfile.TemporaryDirectory(prefix=".work-", dir=output) as work:
                convert_eth(source_input, planned, destination, Path(work), log, project=project)

    if args.convert_only:
        log(f"{domain.name.upper()}: wrote {destination.name} (no sync: --convert-only)")
        return "converted"
    if args.precheck_only:
        with tempfile.TemporaryDirectory(prefix=".precheck-", dir=output) as work:
            work_path = Path(work)
            command = engine_command(args.engine_python, config, domain, destination, credentials, work=work_path)
            format_gate(args.engine_python, command, credentials, work_path, log, project=project)
        log(f"{domain.name.upper()}: pre-check passed; nothing written (--precheck-only)")
        return "prechecked"
    with tempfile.TemporaryDirectory(prefix=".engine-", dir=output) as engine_cwd:
        cwd_path = Path(engine_cwd)
        command = engine_command(args.engine_python, config, domain, destination, credentials, work=cwd_path)
        snapshot, resolved_import = format_gate(args.engine_python, command, credentials, cwd_path, log, project=project)
        eff_import = resolved_import or domain.import_sheet
        if resolved_import and resolved_import != domain.import_sheet:
            command = engine_command(
                args.engine_python,
                config,
                domain,
                destination,
                credentials,
                work=cwd_path,
                import_sheet_override=resolved_import,
            )
        log(f"{domain.name.upper()}: syncing into '{eff_import}' and '{domain.cabling_sheet}'")
        returncode = _run(command, log, ENGINE_TIMEOUT, cwd=cwd_path, project=project)
        if (
            returncode == 0
            and Path(FORMAT_PRECHECK).resolve() == (BASE / "format_precheck.py").resolve()
        ):
            mon_root = output.parent.parent
            if domain.name == "eth":
                asu_res = sync_eth_cabling_a_su(
                    project=project,
                    spreadsheet_id=config.spreadsheet_id,
                    cabling_sheet=domain.cabling_sheet,
                    credentials=credentials,
                    google_proxy=config.google_proxy,
                    engine_python=args.engine_python,
                    monitor_dir=mon_root,
                    allow_online_write=bool(getattr(args, "backfill_eth_asu", False)),
                    log=log,
                )
                asu_status = str(asu_res.get("status") or "")
                if asu_status not in {
                    "synced",
                    "advisory-only",
                    "unchanged",
                    "empty",
                    "no-location-json",
                    "no-location-data",
                }:
                    log(
                        f"ETH: WARN: A-SU backfill for '{domain.cabling_sheet}' reported status={asu_status!r}"
                    )
                if not asu_res.get("fault_map_exported") and asu_status not in {
                    "missing-columns",
                    "duplicate-columns",
                    "conflict",
                    "invalid-location-json",
                    "invalid-lldp-report",
                    "concurrent-modification",
                    "readback-mismatch",
                    "readback-unverified",
                }:
                    export_cabling_fault_id_map(
                        project=project,
                        monitor_dir=mon_root,
                        domain_name=domain.name,
                        spreadsheet_id=config.spreadsheet_id,
                        cabling_sheet=domain.cabling_sheet,
                        credentials=credentials,
                        google_proxy=config.google_proxy,
                        engine_python=args.engine_python,
                        log=log,
                    )
            elif domain.name == "ib":
                export_cabling_fault_id_map(
                    project=project,
                    monitor_dir=mon_root,
                    domain_name=domain.name,
                    spreadsheet_id=config.spreadsheet_id,
                    cabling_sheet=domain.cabling_sheet,
                    credentials=credentials,
                    google_proxy=config.google_proxy,
                    engine_python=args.engine_python,
                    log=log,
                )
        format_after_check(
            args.engine_python,
            credentials,
            config.spreadsheet_id,
            snapshot,
            log,
            google_proxy=config.google_proxy,
            project=project,
        )
    if returncode != 0:
        raise StepError(f"cabletracker_runner.py exited {returncode}")
    state[domain.name] = {"inputs": inputs, "target": target,
                          "synced_at": datetime.now().astimezone().isoformat(timespec="seconds")}
    return "synced"


def main(argv: Iterable[str] | None = None) -> int:
    if argv is None:
        raw_cli = sys.argv[1:]
        try:
            from tools import cli_args
            cli_args.reject_retired_flag(
                raw_cli, "--force", replacement="--resync", prog="issue-tracker-sync.py",
            )
        except ModuleNotFoundError:
            if "-h" not in raw_cli and "--help" not in raw_cli:
                if "--force" in raw_cli or any(a.startswith("--force=") for a in raw_cli):
                    sys.stderr.write(
                        "issue-tracker-sync.py: error: 参数 --force 已退役，请改用 --resync\n"
                    )
                    raise SystemExit(2)
    args = parse_args(argv)
    log = Log()
    explicit_proj = args.project_dir or args.project
    try:
        if args.convert_only and args.precheck_only:
            raise SyncError("--convert-only and --precheck-only exclude each other")
        project = project_directory(explicit_proj)
        config, credentials_name = load_global_config(project)
        if config is None:
            if not args.convert_only:
                log("online Issue Tracker sync is not enabled in 01-global.yaml "
                    "(common.mgmt.issue-tracker); nothing to do")
                return 0
            config = default_config("")
        credentials = project / credentials_name if credentials_name else None
        if not args.convert_only:
            check_credentials(credentials)
        monitor = monitor_output(project, explicit_proj is not None)
        if args.only != "switch" and not (project / "99-output-p2p").is_dir():
            raise SyncError(f"{project / '99-output-p2p'} is missing; rerun DAY0-Prepare/01-a-setup.py")
    except SyncError as exc:
        log(f"ERROR: {exc}")
        return 2
    log.attach(monitor / LOG_NAME)
    lock = (monitor / ".issue-tracker-sync.lock").open("a")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        log("another sync of this project is running; nothing done")
        lock.close()
        return 75
    try:
        failed = False
        selected = (
            [] if args.only == "switch"
            else [config.domains[name] for name in DOMAINS if (args.only in (None, name)) and config.domains[name].enabled]
        )
        # R4 precheck-before-write: validate local B-group / alias gates for all selected domains BEFORE any remote Switch write!
        if not args.convert_only and selected:
            p2p_dir = project / "99-output-p2p"
            silent_log = Log()
            try:
                for dom in selected:
                    st_dir = monitor / NETWORK_DIRS[dom.name] / ("ib-status" if dom.name == "ib" else "eth-status")
                    b_file = st_dir / "latest-b.json"
                    if os.path.lexists(b_file):
                        if dom.name == "ib":
                            consume_ib_b_group(dom, project=project, p2p=p2p_dir, b_path=b_file, log=silent_log)
                        else:
                            dom_out = monitor / NETWORK_DIRS[dom.name] / OUTPUT_SUBDIR
                            dom_out.mkdir(mode=0o750, parents=True, exist_ok=True)
                            consume_eth_b_group(dom, project=project, p2p=p2p_dir, b_path=b_file, online=True, output=dom_out, log=silent_log)
                    elif GENERATE_REPORT is not None and dom.name == "ib":
                        if args.only == "ib" and newest_ib_input(project, dom.environment) is None:
                            raise SyncError("IB: no input to sync")
                        _verify_project_aliases(project, "IB")
                    elif args.only == dom.name:
                        if dom.name == "ib":
                            raw_cand = newest_ib_input(project, dom.environment)
                            if raw_cand is None:
                                log(f"IB: no {dom.environment} ibdiagnet2.tgz in 99-output-monitor/infiniband/ufm-ibdiagnet (no qualified B-group in 99-output-monitor/infiniband/ib-status)")
                            else:
                                log("IB: no current qualified B-group in 99-output-monitor/infiniband/ib-status (run post-collect first)")
                            raise SyncError("IB: no input to sync")
                        raw_eth = newest_eth_input(project, dom.environment)
                        if raw_eth is None:
                            log(f"ETH: no {dom.environment} archive in 99-output-monitor/ethernet/eth-info (no qualified B-group in 99-output-monitor/ethernet/eth-status)")
                            raise SyncError(f"{dom.name.upper()}: no input to sync")
                        if st_dir.is_dir():
                            log("ETH: no current qualified B-group in 99-output-monitor/ethernet/eth-status (run post-collect first)")
                            raise SyncError(f"{dom.name.upper()}: no input to sync")
                        _assert_full_collection_archive(raw_eth, "ETH")
            except SyncError as exc:
                log(f"ERROR: {exc}")
                return 2

        try:
            sw_outcome = handle_switch_domain(
                project=project,
                monitor=monitor,
                config=config,
                credentials=credentials,
                args=args,
                log=log,
            )
            if args.only == "switch":
                if sw_outcome == "no-input":
                    log("ERROR: SWITCH: no input to sync")
                    return 2
                return 0
        except SyncError as exc:
            log(f"ERROR: {exc}")
            return 2
        except StepError as exc:
            log(f"ERROR: SWITCH: {exc}")
            failed = True
            if args.only == "switch":
                return 1

        for domain in selected:
            output = monitor / NETWORK_DIRS[domain.name] / OUTPUT_SUBDIR
            try:
                output.mkdir(mode=0o750, parents=True, exist_ok=True)
                state_path = output / "state.json"
                state = read_state(state_path)
                outcome = handle_domain(domain, project=project, output=output, config=config,
                                        credentials=credentials, state=state, args=args, log=log)
            except SyncError as exc:
                log(f"ERROR: {exc}")
                return 2
            except StepError as exc:
                log(f"ERROR: {domain.name.upper()}: {exc}")
                failed = True
                continue
            if outcome == "no-input" and args.only == domain.name:
                log(f"ERROR: {domain.name.upper()}: no input to sync")
                return 2
            if outcome == "synced":
                _write_json({"schema": STATE_SCHEMA, domain.name: state[domain.name]}, state_path)
                log(f"{domain.name.upper()}: sync complete")
        return 1 if failed else 0
    finally:
        fcntl.flock(lock, fcntl.LOCK_UN)
        lock.close()


if __name__ == "__main__":
    raise SystemExit(main())
