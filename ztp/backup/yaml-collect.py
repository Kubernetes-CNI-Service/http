#!/usr/bin/env python3
"""
读取当前目录下 *devices_config*.csv 文件，SSH 进每台设备备份 startup.yaml、收集 MAC 和序列号。

连接策略：每台设备依次尝试 eth0_ip → 同网段 SVI → eth1_ip → hostname，首个可达地址用于连接。
每台设备只备份一份 yaml 文件。

CSV type 列支持：eth / eth_spx / spx / air（Cumulus）、ib、nvl。

用法：
  python3 yaml-collect.py       # 自动判定当前可达环境；采集时会提示输入密码
  python3 yaml-collect.py -y    # 自动确认提示，密码仍需手动输入
  python3 yaml-collect.py --air # 只备份统一清单中 type=air 的设备

输出目录：<timestamp>-prod-backup/ 或 <timestamp>-air-backup/
  eth/<hostname>.yaml       type=eth/eth_spx/air 的 Cumulus 配置
  spx/<hostname>.yaml       type=spx 的 Cumulus 配置
  ib/<hostname>.yaml        nvos ib 设备配置
  nvl/<hostname>.yaml       nvos nvlink 设备配置
  backup.log                操作日志
  devices_config.csv        收集到的设备信息（devices_config 格式，template 列替换为 sn）
  collection.json           环境、输入清单、采集器和带时区采集时间

"""

import csv
import atexit
import base64
from contextlib import contextmanager
import ctypes
import errno
import fcntl
import getpass
import hashlib
import json
import ipaddress
import os
import re
import select
import secrets
import selectors
import shlex
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import types
import time
from pathlib import Path, PurePosixPath
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from threading import Lock, local

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
ZTP_DIR = os.path.dirname(SCRIPT_DIR)
HTTP_ROOT = os.path.dirname(ZTP_DIR)
ZTP_TOOLS_DIR = os.path.join(ZTP_DIR, "tools")
if HTTP_ROOT not in sys.path:
    sys.path.insert(0, HTTP_ROOT)
if ZTP_TOOLS_DIR not in sys.path:
    sys.path.insert(0, ZTP_TOOLS_DIR)
from environment_probe import detect_environment
from dynamic_air_inventory import dynamic_air_devices, static_air_lease_fallbacks
try:
    import tools.cli_args as cli_args
except ModuleNotFoundError:
    cli_args = None
import tools.device_identity as device_identity
try:
    import tools.devices_csv as devices_csv
except ModuleNotFoundError:
    devices_csv = None

DEFAULT_ETH_USER = "cumulus"
DEFAULT_IB_USER  = "admin"
DEFAULT_NVL_USER = "admin"

ETH_YAML_PATH = "/etc/nvue.d/startup.yaml"
IB_YAML_PATH  = "/etc/sonic/nvue.d/startup.yaml"
NVL_YAML_PATH = "/etc/sonic/nvue.d/startup.yaml"

SN_CMD = "nv show platform 2>/dev/null | awk '/serial-number/ {print $NF; exit}'"

SSH_OPTS = [
    "-o", "LogLevel=ERROR",
    "-o", "ConnectTimeout=5",
    "-o", "ServerAliveInterval=10",
]

_AUTO_YES = False
_ENVIRONMENT = "prod"
_ASKPASS_PATH = None
_ASKPASS_DIR = None
_ASKPASS_PATH_IDENTITY = None
_ASKPASS_DIR_IDENTITY = None
_AUTH_MODES = {}
_AUTH_LOCK = Lock()
_PLATFORM_AUTH_HALTED = {}
_PLATFORM_PW_VERIFIED = {"eth": False, "spx": False, "ib": False, "nvl": False}
_PLATFORM_AUTH_STATE_LOCK = Lock()
_PLATFORM_FIRST_PW_LOCKS = {"eth": Lock(), "spx": Lock(), "ib": Lock(), "nvl": Lock()}


def _platform_password_slot(fmt):
    cleaned = str(fmt or "").strip().lower()
    if cleaned in {"spx", "spx_leaf", "spx_spine"}:
        return "spx"
    if cleaned == "ib":
        return "ib"
    if cleaned == "nvl":
        return "nvl"
    return "eth"


def reset_platform_auth_state():
    with _PLATFORM_AUTH_STATE_LOCK:
        _PLATFORM_AUTH_HALTED.clear()
        for slot in ("eth", "spx", "ib", "nvl"):
            _PLATFORM_PW_VERIFIED[slot] = False


def get_platform_auth_halt(slot, password=None):
    if not slot:
        return None
    with _PLATFORM_AUTH_STATE_LOCK:
        entry = _PLATFORM_AUTH_HALTED.get(slot)
        if entry is None:
            return None
        code, detail, halted_pw = entry
        if password is not None and halted_pw is not None and password != halted_pw:
            del _PLATFORM_AUTH_HALTED[slot]
            _PLATFORM_PW_VERIFIED[slot] = False
            return None
        return (code, detail)


def trip_platform_auth_halt(slot, code, detail="", password=None):
    if not slot:
        return None
    with _PLATFORM_AUTH_STATE_LOCK:
        existing = _PLATFORM_AUTH_HALTED.get(slot)
        if existing is None or (password is not None and existing[2] != password):
            _PLATFORM_AUTH_HALTED[slot] = (str(code), str(detail or ""), password)
            _PLATFORM_PW_VERIFIED[slot] = False
        code_out, detail_out, _pw = _PLATFORM_AUTH_HALTED[slot]
        return (code_out, detail_out)


def mark_platform_password_verified(slot, password=None):
    if not slot:
        return
    with _PLATFORM_AUTH_STATE_LOCK:
        existing = _PLATFORM_AUTH_HALTED.get(slot)
        if existing is None or (password is not None and existing[2] != password):
            if existing is not None:
                del _PLATFORM_AUTH_HALTED[slot]
            _PLATFORM_PW_VERIFIED[slot] = True


def is_platform_password_verified(slot):
    if not slot:
        return True
    with _PLATFORM_AUTH_STATE_LOCK:
        return bool(_PLATFORM_PW_VERIFIED.get(slot, False))

_SSH_BINARY = None
_SSH_BINARY_IDENTITY = None
_SSH_KEYSCAN_BINARY = None
_SSH_KEYSCAN_BINARY_IDENTITY = None
_KNOWN_HOSTS_COMMAND_EVIDENCE = None
_SAFE_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$")
_EXPECTED_DEVICE_CORE_PREFIX = (
    "hostname", "type", "template", "eth0_ip", "netmask", "eth0_gw",
    "eth0_mac",
)
BACKUP_RETENTION_CAP = 100
_BACKUP_FAMILIES = frozenset({"eth", "spx", "ib", "nvl"})
# 不做 YAML 备份的非交换机行：server_mgmt 是 server 的新写法；server_ufm 是 UFM，
# 只填前 7 列（owner 2026-10-19..22）；eth_jump 只是跳板。
_NON_SWITCH_TYPES = frozenset({"server", "server_mgmt", "server_ufm", "server_bcm", "server_minerva", "eth_jump"})
_CANONICAL_BATCH_RE = re.compile(
    r"^(?P<date>\d{8})_(?P<time>\d{4})-(?:(?P<environment>prod|air)-)?backup$"
)
_LEGACY_BATCH_RE = re.compile(r"^(?P<date>\d{8})_(?P<time>\d{6})$")
_KNOWN_HOSTS_PIN_RE = re.compile(r"^[0-9a-f]{64}\.known_hosts$")
_BACKUP_GITKEEP_BYTES = b"# Retain this empty runtime-output skeleton in source checkouts.\n"


class BackupRetentionError(RuntimeError):
    """The backup tree cannot be safely deduplicated or retained."""


class _HostKeyScanUnavailable(RuntimeError):
    """A bounded key scan obtained no host key; caller decides its context."""


class _FirstUseHostKeyUnavailable(RuntimeError):
    """Only an unpinned target may be skipped as a connection candidate."""


def _parse_backup_batch_name(name):
    """Parse every observed batch grammar without lexicographic guessing."""
    if Path(name).name != name:
        raise ValueError("backup batch name is not a direct child")
    match = _CANONICAL_BATCH_RE.fullmatch(name)
    legacy = False
    if match is None:
        match = _LEGACY_BATCH_RE.fullmatch(name)
        legacy = True
    if match is None:
        raise ValueError(f"unparseable backup batch name: {name}")
    try:
        timestamp = datetime.strptime(
            match.group("date") + match.group("time"),
            "%Y%m%d%H%M%S" if legacy else "%Y%m%d%H%M",
        )
    except ValueError as exc:
        raise ValueError(f"invalid backup batch timestamp: {name}") from exc
    environment = None if legacy else (match.group("environment") or "prod")
    return {
        "name": name,
        "timestamp": timestamp,
        "environment": environment,
        "legacy_requires_inventory": legacy,
    }


def _retention_identity(metadata):
    return (
        metadata.st_dev, metadata.st_ino, stat.S_IFMT(metadata.st_mode),
        metadata.st_nlink, metadata.st_uid, metadata.st_gid,
        stat.S_IMODE(metadata.st_mode), metadata.st_size,
        metadata.st_mtime_ns, metadata.st_ctime_ns,
    )


def _same_directory_authority(expected, current):
    actual = _retention_identity(current)
    # Child deletion changes nlink/size/timestamps.  The held directory
    # authority is its dev/inode/type/owner/mode, not mutable child counters.
    indexes = (0, 1, 2, 4, 5, 6)
    return all(expected[index] == actual[index] for index in indexes)


def _validate_backup_leaf_names(names):
    seen = {}
    for name in names:
        if not name.endswith(".yaml"):
            raise BackupRetentionError(f"backup leaf is not YAML: {name}")
        hostname = name[:-5]
        if not _SAFE_HOSTNAME_RE.fullmatch(hostname):
            raise BackupRetentionError(f"invalid backup hostname: {hostname}")
        folded = hostname.casefold()
        if folded in seen:
            raise BackupRetentionError(
                f"casefold backup identity collision: {seen[folded]}/{hostname}"
            )
        seen[folded] = hostname
    return seen


def _hash_regular_file(path, expected):
    descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        opened = os.fstat(descriptor)
        if _retention_identity(opened) != expected:
            raise BackupRetentionError(f"backup object changed while opening: {path.name}")
        digest = hashlib.sha256()
        while True:
            chunk = os.read(descriptor, 64 * 1024)
            if not chunk:
                break
            digest.update(chunk)
        if _retention_identity(os.fstat(descriptor)) != expected:
            raise BackupRetentionError(f"backup object changed while reading: {path.name}")
        return digest.hexdigest()
    finally:
        os.close(descriptor)


def _maybe_fchown_as_root(fd, target_uid, target_gid):
    """When running as root over an operator-owned backup tree, preserve operator ownership."""
    if os.geteuid() == 0 and target_uid is not None and target_gid is not None:
        cur = os.fstat(fd)
        if cur.st_uid != target_uid or cur.st_gid != target_gid:
            os.fchown(fd, target_uid, target_gid)


def _validate_retention_known_hosts_directory(entry, root_device, *, owner_uid=None):
    """Validate the one managed non-batch directory retained beside batches."""
    eff_uid = os.geteuid() if owner_uid is None else owner_uid
    metadata = entry.stat(follow_symlinks=False)
    if (
        not stat.S_ISDIR(metadata.st_mode)
        or metadata.st_uid != eff_uid
        or metadata.st_dev != root_device
        or stat.S_IMODE(metadata.st_mode) != 0o700
    ):
        raise BackupRetentionError("unsafe .ssh-known-hosts directory")
    for pin in sorted(os.scandir(entry.path), key=lambda item: item.name):
        pin_metadata = pin.stat(follow_symlinks=False)
        if (
            _KNOWN_HOSTS_PIN_RE.fullmatch(pin.name) is None
            or not stat.S_ISREG(pin_metadata.st_mode)
            or pin_metadata.st_nlink != 1
            or pin_metadata.st_uid != eff_uid
            or pin_metadata.st_dev != root_device
            or stat.S_IMODE(pin_metadata.st_mode) != 0o600
        ):
            raise BackupRetentionError(f"unsafe SSH host-key pin: {pin.name}")
        identity = _retention_identity(pin_metadata)
        _hash_regular_file(pin.path, identity)


def _validate_retention_gitkeep(entry, root_device, *, owner_uid=None):
    """Retain only the shipped skeleton marker, never an arbitrary hidden file."""
    eff_uid = os.geteuid() if owner_uid is None else owner_uid
    allowed_uids = {0, eff_uid} if os.geteuid() == 0 else {eff_uid}
    try:
        metadata = entry.stat(follow_symlinks=False)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_uid not in allowed_uids
            or metadata.st_dev != root_device
            or metadata.st_nlink != 1
            or stat.S_IMODE(metadata.st_mode) not in (0o600, 0o644)
            or metadata.st_size != len(_BACKUP_GITKEEP_BYTES)
        ):
            raise BackupRetentionError("unsafe .gitkeep skeleton marker")
        expected = _retention_identity(metadata)
        descriptor = os.open(
            entry.path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK,
        )
        try:
            if _retention_identity(os.fstat(descriptor)) != expected:
                raise BackupRetentionError(".gitkeep changed while opening")
            # One bounded read also rejects trailing bytes; a replaced FIFO
            # cannot block open or read, and its descriptor identity is refused.
            if os.read(descriptor, len(_BACKUP_GITKEEP_BYTES) + 1) != _BACKUP_GITKEEP_BYTES:
                raise BackupRetentionError("unknown .gitkeep skeleton contents")
            if _retention_identity(os.fstat(descriptor)) != expected:
                raise BackupRetentionError(".gitkeep changed while reading")
            # DirEntry.stat caches: use a fresh named lookup after the held read.
            if _retention_identity(os.stat(entry.path, follow_symlinks=False)) != expected:
                raise BackupRetentionError(".gitkeep named identity changed")
        finally:
            os.close(descriptor)
    except OSError as exc:
        raise BackupRetentionError("cannot safely read .gitkeep skeleton marker") from exc


def _verify_ignorable_ds_store_at(parent_fd, name=".DS_Store", *, root_device=None, owner_uid=None):
    """Verify one .DS_Store via O_NOFOLLOW + regular file identity check (FB4/5-R6)."""
    if name != ".DS_Store":
        return None
    eff_uid = os.geteuid() if owner_uid is None else owner_uid
    allowed_uids = {0, eff_uid} if os.geteuid() == 0 else {eff_uid}
    try:
        ds_meta = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    except FileNotFoundError:
        return None
    if (
        not stat.S_ISREG(ds_meta.st_mode)
        or ds_meta.st_nlink != 1
        or ds_meta.st_uid not in allowed_uids
        or (root_device is not None and ds_meta.st_dev != root_device)
        or (stat.S_IMODE(ds_meta.st_mode) & 0o022) != 0
    ):
        raise BackupRetentionError("unsafe .DS_Store entry in backup tree")
    expected = _retention_identity(ds_meta)
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
    try:
        fd = os.open(name, flags, dir_fd=parent_fd)
    except OSError as exc:
        raise BackupRetentionError("unsafe .DS_Store entry in backup tree") from exc
    try:
        opened = os.fstat(fd)
        if not stat.S_ISREG(opened.st_mode) or _retention_identity(opened) != expected:
            raise BackupRetentionError("unsafe .DS_Store entry in backup tree")
    finally:
        os.close(fd)
    return expected


def _verify_ignorable_ds_store_entry(dir_entry, root_device, *, owner_uid=None):
    """Verify a scandir DirEntry named .DS_Store using O_NOFOLLOW + regular file check."""
    if dir_entry.name != ".DS_Store":
        return None
    parent_fd = os.open(
        os.path.dirname(dir_entry.path),
        os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
    )
    try:
        return _verify_ignorable_ds_store_at(
            parent_fd, dir_entry.name, root_device=root_device, owner_uid=owner_uid,
        )
    finally:
        os.close(parent_fd)


def _scan_backup_tree(canonical_root):
    root_metadata = os.lstat(canonical_root)
    if (
        not stat.S_ISDIR(root_metadata.st_mode)
        or (os.geteuid() != 0 and root_metadata.st_uid != os.geteuid())
        or stat.S_IMODE(root_metadata.st_mode) != 0o700
    ):
        raise BackupRetentionError("backup root must be an owned real 0700 directory")
    root_device = root_metadata.st_dev
    owner_uid = root_metadata.st_uid

    batches = []
    for entry in sorted(os.scandir(canonical_root), key=lambda item: item.name):
        if entry.name == ".DS_Store":
            _verify_ignorable_ds_store_entry(entry, root_device, owner_uid=owner_uid)
            continue
        if entry.name == ".gitkeep":
            _validate_retention_gitkeep(entry, root_device, owner_uid=owner_uid)
            continue
        if entry.name == ".ssh-known-hosts":
            _validate_retention_known_hosts_directory(entry, root_device, owner_uid=owner_uid)
            continue
        if entry.name.startswith(".partial-"):
            metadata = entry.stat(follow_symlinks=False)
            if (
                not stat.S_ISDIR(metadata.st_mode) or metadata.st_dev != root_device
                or metadata.st_uid != owner_uid
                or stat.S_IMODE(metadata.st_mode) != 0o700
            ):
                raise BackupRetentionError("unsafe partial backup entry")
            continue
        try:
            parsed = _parse_backup_batch_name(entry.name)
        except ValueError as exc:
            raise BackupRetentionError(str(exc)) from exc
        metadata = entry.stat(follow_symlinks=False)
        if (
            not stat.S_ISDIR(metadata.st_mode)
            or metadata.st_uid != owner_uid
            or metadata.st_dev != root_device
            or stat.S_IMODE(metadata.st_mode) != 0o700
        ):
            raise BackupRetentionError(f"unsafe backup batch: {entry.name}")
        batch = {
            **parsed, "path": Path(entry.path), "identity": _retention_identity(metadata),
            "files": {}, "metadata": [], "families": {}, "ds_store": [],
        }
        for child in sorted(os.scandir(entry.path), key=lambda item: item.name):
            if child.name == ".DS_Store":
                ds_identity = _verify_ignorable_ds_store_entry(child, root_device, owner_uid=owner_uid)
                batch["ds_store"].append({
                    "path": Path(child.path),
                    "relative": f"{entry.name}/.DS_Store",
                    "identity": ds_identity,
                })
                continue
            child_metadata = child.stat(follow_symlinks=False)
            if child_metadata.st_dev != root_device or child_metadata.st_uid != owner_uid:
                raise BackupRetentionError(f"backup child crosses authority: {entry.name}/{child.name}")
            if stat.S_ISDIR(child_metadata.st_mode):
                if child.name not in _BACKUP_FAMILIES:
                    raise BackupRetentionError(f"unknown backup family: {child.name}")
                if stat.S_IMODE(child_metadata.st_mode) != 0o700:
                    raise BackupRetentionError(
                        f"unsafe backup family mode: {entry.name}/{child.name}"
                    )
                family = {"path": Path(child.path), "identity": _retention_identity(child_metadata)}
                leaves = []
                for leaf in sorted(os.scandir(child.path), key=lambda item: item.name):
                    if leaf.name == ".DS_Store":
                        ds_identity = _verify_ignorable_ds_store_entry(leaf, root_device, owner_uid=owner_uid)
                        batch["ds_store"].append({
                            "path": Path(leaf.path),
                            "relative": f"{entry.name}/{child.name}/.DS_Store",
                            "identity": ds_identity,
                        })
                        continue
                    leaves.append(leaf)
                _validate_backup_leaf_names([leaf.name for leaf in leaves])
                for leaf in leaves:
                    leaf_metadata = leaf.stat(follow_symlinks=False)
                    if (
                        not stat.S_ISREG(leaf_metadata.st_mode)
                        or leaf_metadata.st_nlink != 1
                        or leaf_metadata.st_uid != owner_uid
                        or leaf_metadata.st_dev != root_device
                        or stat.S_IMODE(leaf_metadata.st_mode) != 0o600
                        or not leaf.name.endswith(".yaml")
                    ):
                        raise BackupRetentionError(
                            f"unsafe backup YAML: {entry.name}/{child.name}/{leaf.name}"
                        )
                    hostname = leaf.name[:-5]
                    folded = hostname.casefold()
                    identity = _retention_identity(leaf_metadata)
                    relative = f"{entry.name}/{child.name}/{leaf.name}"
                    batch["files"][(child.name, folded)] = {
                        "path": Path(leaf.path), "relative": relative,
                        "family": child.name, "hostname": hostname,
                        "identity": identity,
                        "sha256": _hash_regular_file(leaf.path, identity),
                    }
                batch["families"][child.name] = family
            elif stat.S_ISREG(child_metadata.st_mode) and child_metadata.st_nlink == 1:
                if stat.S_IMODE(child_metadata.st_mode) != 0o600:
                    raise BackupRetentionError(
                        f"unsafe backup metadata mode: {entry.name}/{child.name}"
                    )
                identity = _retention_identity(child_metadata)
                digest = _hash_regular_file(child.path, identity)
                batch["metadata"].append({
                    "path": Path(child.path), "identity": identity,
                    "sha256": digest,
                })
            else:
                raise BackupRetentionError(f"unsafe backup metadata: {entry.name}/{child.name}")
        batches.append(batch)
    return batches


def _tree_inventory_sha256(batch):
    rows = []
    rows.append([batch["name"], list(batch["identity"])])
    for family, record in sorted(batch["families"].items()):
        rows.append([family, list(record["identity"])])
    for key, record in sorted(batch["files"].items()):
        rows.append([list(key), list(record["identity"]), record["sha256"]])
    for record in sorted(batch["metadata"], key=lambda item: item["path"].name):
        rows.append([
            record["path"].name, list(record["identity"]), record["sha256"],
        ])
    payload = json.dumps(rows, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _tree_inventory_objects(batch):
    """Return reviewable type/mode metadata for an already validated tree."""
    rows = [{
        "path": batch["name"], "type": "directory",
        "mode": f"{batch['identity'][6]:04o}",
        "identity": list(batch["identity"]),
    }]
    for family, record in sorted(batch["families"].items()):
        rows.append({
            "path": f"{batch['name']}/{family}", "type": "directory",
            "mode": f"{record['identity'][6]:04o}",
            "identity": list(record["identity"]),
        })
    for record in sorted(batch["files"].values(), key=lambda item: item["relative"]):
        rows.append({
            "path": record["relative"], "type": "regular", "mode":
            f"{record['identity'][6]:04o}", "sha256": record["sha256"],
            "identity": list(record["identity"]),
        })
    for record in sorted(batch["metadata"], key=lambda item: item["path"].name):
        rows.append({
            "path": f"{batch['name']}/{record['path'].name}",
            "type": "regular", "mode": f"{record['identity'][6]:04o}",
            "sha256": record["sha256"], "identity": list(record["identity"]),
        })
    return rows


def _inventory_object_matches(approved, current):
    if any(approved.get(key) != current.get(key) for key in ("path", "type", "mode")):
        return False
    approved_identity = approved.get("identity")
    current_identity = current.get("identity")
    if (
        not isinstance(approved_identity, list) or len(approved_identity) != 10
        or not isinstance(current_identity, list) or len(current_identity) != 10
    ):
        return False
    if current["type"] == "directory":
        indexes = (0, 1, 2, 4, 5, 6)
        return all(approved_identity[index] == current_identity[index] for index in indexes)
    return (
        approved.get("sha256") == current.get("sha256")
        and approved_identity == current_identity
    )


def _load_legacy_retention_inventory(path, canonical_root, batches, deleted_paths):
    if path is None:
        raise BackupRetentionError(
            "suffixless legacy backup requires an operator-reviewed migration inventory"
        )
    inventory_path = Path(path)
    descriptor = os.open(
        inventory_path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW,
    )
    try:
        metadata = os.fstat(descriptor)
        if (
            not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1
            or metadata.st_uid != os.geteuid()
            or stat.S_IMODE(metadata.st_mode) != 0o600
            or metadata.st_size > 16 * 1024 * 1024
        ):
            raise BackupRetentionError(
                "migration inventory must be a bounded owned 0600 regular file"
            )
        payload = bytearray()
        while True:
            chunk = os.read(descriptor, min(64 * 1024, 16 * 1024 * 1024 + 1 - len(payload)))
            if not chunk:
                break
            payload.extend(chunk)
            if len(payload) > 16 * 1024 * 1024:
                raise BackupRetentionError("migration inventory is oversized")
        if _retention_identity(os.fstat(descriptor)) != _retention_identity(metadata):
            raise BackupRetentionError("migration inventory changed while reading")
        document = json.loads(payload.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise BackupRetentionError("migration inventory is unreadable") from exc
    finally:
        os.close(descriptor)
    if document.get("schema_version") != 1 or document.get("canonical_root") != str(canonical_root):
        raise BackupRetentionError("migration inventory root binding is invalid")
    rows = document.get("batches")
    if not isinstance(rows, list):
        raise BackupRetentionError("migration inventory batch list is invalid")
    by_name = {row.get("name"): row for row in rows if isinstance(row, dict)}
    for batch in batches:
        if not batch["legacy_requires_inventory"]:
            continue
        row = by_name.get(batch["name"])
        authorized = (
            row is not None and row.get("environment") in {"prod", "air"}
            and row.get("allow_retention") is True
        )
        if authorized and row.get("tree_sha256") != _tree_inventory_sha256(batch):
            approved_rows = row.get("objects")
            current_rows = _tree_inventory_objects(batch)
            if not isinstance(approved_rows, list):
                authorized = False
            else:
                approved = {
                    item.get("path"): item for item in approved_rows
                    if isinstance(item, dict) and isinstance(item.get("path"), str)
                }
                current = {item["path"]: item for item in current_rows}
                authorized = (
                    len(approved) == len(approved_rows)
                    and set(current).issubset(approved)
                    and all(_inventory_object_matches(approved[name], item)
                            for name, item in current.items())
                    and (set(approved) - set(current)).issubset(deleted_paths)
                )
        if not authorized:
            raise BackupRetentionError(
                f"legacy migration inventory does not authorize exact tree: {batch['name']}"
            )
        batch["environment"] = row["environment"]


def _write_legacy_retention_inventory(output_root, destination, assignments, *,
                                      approve=False):
    """Prepare, then separately approve, an exact suffixless-batch inventory."""
    canonical_root = Path(output_root).resolve(strict=True)
    batches = _scan_backup_tree(canonical_root)
    legacy = [batch for batch in batches if batch["legacy_requires_inventory"]]
    expected_names = {batch["name"] for batch in legacy}
    if set(assignments) != expected_names or any(
        value not in {"prod", "air"} for value in assignments.values()
    ):
        raise BackupRetentionError(
            "migration inventory needs one explicit prod/air assignment per legacy batch"
        )
    rows = [
        {
            "name": batch["name"],
            "timestamp": batch["timestamp"].isoformat(),
            "environment": assignments[batch["name"]],
            "tree_sha256": _tree_inventory_sha256(batch),
            "objects": _tree_inventory_objects(batch),
            "allow_retention": bool(approve),
        }
        for batch in sorted(legacy, key=lambda item: (item["timestamp"], item["name"]))
    ]
    document = {
        "schema_version": 1,
        "canonical_root": str(canonical_root),
        "batches": rows,
    }
    destination = Path(destination)
    parent = destination.parent.resolve(strict=True)
    if parent == canonical_root or canonical_root in parent.parents:
        raise BackupRetentionError("migration inventory must be outside the backup root")
    existing_identity = None
    if approve:
        try:
            metadata = os.lstat(destination)
        except FileNotFoundError as exc:
            raise BackupRetentionError(
                "prepare the migration inventory before approving it"
            ) from exc
        if (
            not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1
            or metadata.st_uid != os.geteuid() or stat.S_IMODE(metadata.st_mode) != 0o600
        ):
            raise BackupRetentionError("prepared migration inventory is unsafe")
        existing_identity = _retention_identity(metadata)
        try:
            prepared = json.loads(destination.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise BackupRetentionError("prepared migration inventory is unreadable") from exc
        expected_prepared = {
            **document,
            "batches": [{**row, "allow_retention": False} for row in rows],
        }
        if prepared != expected_prepared:
            raise BackupRetentionError(
                "prepared migration inventory no longer binds the exact tree"
            )
    elif destination.exists() or destination.is_symlink():
        raise BackupRetentionError("migration inventory already exists; review it explicitly")

    payload = (
        json.dumps(document, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")
    parent_fd = os.open(
        parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
    )
    temporary_name = f".{destination.name}.tmp-{secrets.token_hex(16)}"
    descriptor = None
    try:
        descriptor = os.open(
            temporary_name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW,
            0o600, dir_fd=parent_fd,
        )
        os.fchmod(descriptor, 0o600)
        view = memoryview(payload)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise OSError("short write while publishing migration inventory")
            view = view[written:]
        os.fsync(descriptor)
        os.close(descriptor)
        descriptor = None
        if approve:
            current = os.lstat(destination)
            if _retention_identity(current) != existing_identity:
                raise BackupRetentionError("migration inventory rebound before approval")
        os.replace(temporary_name, destination.name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
        os.fsync(parent_fd)
    finally:
        if descriptor is not None:
            os.close(descriptor)
        try:
            os.unlink(temporary_name, dir_fd=parent_fd)
        except FileNotFoundError:
            pass
        os.close(parent_fd)
    return destination


def _append_retention_journal(handle, event, record, **fields):
    row = {
        "event": event, "path": record.get("relative", record["path"].name),
        **fields,
    }
    handle.write(json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n")
    handle.flush()
    os.fsync(handle.fileno())


def _plan_retention_delete(journal, record, kind):
    transaction = secrets.token_hex(16)
    _append_retention_journal(
        journal, "delete-planned", record, transaction=transaction, kind=kind,
        identity=list(record["identity"]),
    )
    return transaction


def _finish_retention_delete(journal, record, transaction, *, recovered=False):
    _append_retention_journal(
        journal, "delete-recovered" if recovered else "delete-applied", record,
        transaction=transaction,
    )


def _validated_retention_relative(path, kind):
    relative = PurePosixPath(path)
    parts = relative.parts
    if (
        relative.is_absolute() or not parts or ".." in parts or "." in parts
        or any(Path(part).name != part for part in parts)
    ):
        raise BackupRetentionError("retention journal path is unsafe")
    try:
        _parse_backup_batch_name(parts[0])
    except ValueError as exc:
        raise BackupRetentionError("retention journal batch is invalid") from exc
    if kind == "directory":
        if len(parts) == 2 and parts[1] not in _BACKUP_FAMILIES:
            raise BackupRetentionError("retention journal family is invalid")
        if len(parts) not in {1, 2}:
            raise BackupRetentionError("retention journal directory depth is invalid")
    elif kind == "regular":
        if len(parts) == 3:
            if parts[1] not in _BACKUP_FAMILIES:
                raise BackupRetentionError("retention journal family is invalid")
            if parts[2] != ".DS_Store":
                _validate_backup_leaf_names([parts[2]])
        elif len(parts) != 2:
            raise BackupRetentionError("retention journal file depth is invalid")
    else:
        raise BackupRetentionError("retention journal object kind is invalid")
    return parts


@contextmanager
def _held_retention_parent(root_fd, relative, kind):
    parts = _validated_retention_relative(relative, kind)
    root_meta = os.fstat(root_fd)
    if os.geteuid() != 0 and root_meta.st_uid != os.geteuid():
        raise BackupRetentionError("retention deletion parent is unsafe")
    owner_uid = root_meta.st_uid
    descriptor = os.dup(root_fd)
    try:
        for component in parts[:-1]:
            child = os.open(
                component,
                os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
                dir_fd=descriptor,
            )
            os.close(descriptor)
            descriptor = child
            metadata = os.fstat(descriptor)
            if not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != owner_uid:
                raise BackupRetentionError("retention deletion parent is unsafe")
        yield descriptor, parts[-1]
    finally:
        os.close(descriptor)


def _recover_retention_journal(canonical_root, root_fd, journal):
    """Finish exact identity-bound deletions that stopped after durable intent."""
    journal.flush()
    journal.seek(0)
    pending = {}
    seen = set()
    completed_paths = set()
    for line_number, line in enumerate(journal, start=1):
        try:
            row = json.loads(line)
        except json.JSONDecodeError as exc:
            raise BackupRetentionError(
                f"retention journal line {line_number} is invalid"
            ) from exc
        transaction = row.get("transaction")
        event = row.get("event")
        if not isinstance(transaction, str) or not re.fullmatch(r"[0-9a-f]{32}", transaction):
            raise BackupRetentionError("retention journal transaction is invalid")
        if event == "delete-planned":
            if transaction in seen:
                raise BackupRetentionError("retention journal transaction is duplicated")
            identity = row.get("identity")
            if (
                not isinstance(row.get("path"), str)
                or not isinstance(identity, list) or len(identity) != 10
                or any(not isinstance(value, int) for value in identity)
            ):
                raise BackupRetentionError("retention journal plan is invalid")
            _validated_retention_relative(row["path"], row.get("kind"))
            pending[transaction] = row
            seen.add(transaction)
        elif event in {"delete-applied", "delete-recovered"}:
            if transaction not in pending:
                raise BackupRetentionError("retention journal completion has no plan")
            planned = pending.pop(transaction)
            if row.get("path") != planned["path"]:
                raise BackupRetentionError("retention journal completion path changed")
            completed_paths.add(row["path"])
        else:
            raise BackupRetentionError("retention journal event is invalid")
    root_device = os.fstat(root_fd).st_dev
    journal.seek(0, os.SEEK_END)
    for transaction, row in pending.items():
        parts = _validated_retention_relative(row["path"], row["kind"])
        target = canonical_root.joinpath(*parts)
        record = {
            "path": target, "relative": row["path"],
            "identity": tuple(row["identity"]),
        }
        with _held_retention_parent(root_fd, row["path"], row["kind"]) as (
            parent_fd, name,
        ):
            try:
                current = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
            except FileNotFoundError:
                _finish_retention_delete(journal, record, transaction, recovered=True)
                completed_paths.add(row["path"])
                continue
            matches = (
                _same_directory_authority(record["identity"], current)
                if row["kind"] == "directory"
                else _retention_identity(current) == record["identity"]
            )
            if not matches:
                raise BackupRetentionError(
                    f"retention recovery target rebound: {row['path']}"
                )
            if row["kind"] == "directory":
                dir_fd = os.open(
                    name,
                    os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
                    dir_fd=parent_fd,
                )
                try:
                    if not _same_directory_authority(record["identity"], os.fstat(dir_fd)):
                        raise BackupRetentionError(
                            f"retention recovery target rebound: {row['path']}"
                        )
                    unexpected = sorted(set(os.listdir(dir_fd)) - {".DS_Store"})
                    if unexpected:
                        raise BackupRetentionError(
                            f"retention recovery directory contains unexpected entries: {row['path']}"
                        )
                    ds_identity = _verify_ignorable_ds_store_at(
                        dir_fd, ".DS_Store", root_device=root_device,
                        owner_uid=os.fstat(root_fd).st_uid,
                    )
                    if ds_identity is not None:
                        ds_relative = f"{row['path']}/.DS_Store"
                        ds_record = {
                            "path": canonical_root / ds_relative,
                            "relative": ds_relative,
                            "identity": ds_identity,
                        }
                        ds_tx = _plan_retention_delete(journal, ds_record, "regular")
                        os.unlink(".DS_Store", dir_fd=dir_fd)
                        _finish_retention_delete(journal, ds_record, ds_tx, recovered=True)
                        completed_paths.add(ds_relative)
                finally:
                    os.close(dir_fd)
                os.rmdir(name, dir_fd=parent_fd)
            else:
                os.unlink(name, dir_fd=parent_fd)
        _finish_retention_delete(journal, record, transaction, recovered=True)
        completed_paths.add(row["path"])
    return completed_paths


def _unlink_retention_file(record, journal, root_fd):
    with _held_retention_parent(root_fd, record["relative"], "regular") as (
        parent_fd, name,
    ):
        current = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        if _retention_identity(current) != record["identity"]:
            raise BackupRetentionError(f"backup deletion target rebound: {name}")
        transaction = _plan_retention_delete(journal, record, "regular")
        os.unlink(name, dir_fd=parent_fd)
    _finish_retention_delete(journal, record, transaction)


def _delete_retention_batch(batch, journal, root_fd):
    for record in sorted(batch["files"].values(), key=lambda item: item["relative"]):
        if record["path"].exists():
            _unlink_retention_file(record, journal, root_fd)
    for record in sorted(batch["metadata"], key=lambda item: item["path"].name):
        if record["path"].exists():
            record = {**record, "relative": f"{batch['name']}/{record['path'].name}"}
            _unlink_retention_file(record, journal, root_fd)
    for record in sorted(
        batch.get("ds_store", ()),
        key=lambda item: (-len(PurePosixPath(item["relative"]).parts), item["relative"]),
    ):
        if os.path.lexists(record["path"]):
            _unlink_retention_file(record, journal, root_fd)
    for family in sorted(batch["families"]):
        family_record = batch["families"][family]
        record = {
            **family_record, "relative": f"{batch['name']}/{family}",
        }
        with _held_retention_parent(root_fd, record["relative"], "directory") as (
            parent_fd, name,
        ):
            current = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
            if not _same_directory_authority(family_record["identity"], current):
                raise BackupRetentionError(
                    f"backup family rebound: {batch['name']}/{family}"
                )
            transaction = _plan_retention_delete(journal, record, "directory")
            os.rmdir(name, dir_fd=parent_fd)
        _finish_retention_delete(journal, record, transaction)
    with _held_retention_parent(root_fd, batch["name"], "directory") as (
        parent_fd, name,
    ):
        current = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        if not _same_directory_authority(batch["identity"], current):
            raise BackupRetentionError(f"backup batch rebound: {batch['name']}")
        transaction = _plan_retention_delete(journal, batch, "directory")
        os.rmdir(name, dir_fd=parent_fd)
    _finish_retention_delete(journal, batch, transaction)


def _open_private_retention_file(path, *, expected_uid=None, expected_gid=None):
    flags = os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW
    eff_uid = os.geteuid() if expected_uid is None else expected_uid
    try:
        descriptor = os.open(path, flags | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        descriptor = os.open(path, flags)
    if os.geteuid() == 0 and expected_uid is not None:
        cur_meta = os.fstat(descriptor)
        if cur_meta.st_uid in {0, eff_uid}:
            _maybe_fchown_as_root(descriptor, eff_uid, expected_gid)
            os.fchmod(descriptor, 0o600)
    metadata = os.fstat(descriptor)
    if (
        not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1
        or metadata.st_uid != eff_uid or stat.S_IMODE(metadata.st_mode) != 0o600
    ):
        os.close(descriptor)
        raise BackupRetentionError(f"unsafe retention state file: {Path(path).name}")
    return descriptor


def _open_retention_lock(canonical_root):
    root_meta = os.lstat(canonical_root)
    if os.geteuid() != 0 and root_meta.st_uid != os.geteuid():
        raise BackupRetentionError(f"unsafe retention state file: {Path(canonical_root).name}")
    lock_path = canonical_root.parent / f".{canonical_root.name}.retention.lock"
    return _open_private_retention_file(
        lock_path, expected_uid=root_meta.st_uid, expected_gid=root_meta.st_gid,
    )


def _apply_backup_retention(output_root, current_batch_name, *, environment,
                            migration_inventory=None, _held_lock_fd=None):
    """Deduplicate and count-prune one fully published backup stream."""
    if environment not in {"prod", "air"}:
        raise BackupRetentionError("backup retention environment is invalid")
    requested = Path(output_root)
    link_before = os.lstat(requested)
    canonical_root = requested.resolve(strict=True)
    if stat.S_ISLNK(link_before.st_mode):
        link_after = os.lstat(requested)
        if _retention_identity(link_before) != _retention_identity(link_after):
            raise BackupRetentionError("backup root link changed during binding")
    root_fd = os.open(
        canonical_root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
    )
    owns_lock = _held_lock_fd is None
    lock_fd = _open_retention_lock(canonical_root) if owns_lock else _held_lock_fd
    journal_path = canonical_root.parent / f".{canonical_root.name}.retention.jsonl"
    journal_fd = None
    try:
        root_metadata = os.fstat(root_fd)
        if (root_metadata.st_dev, root_metadata.st_ino) != (
            os.lstat(canonical_root).st_dev, os.lstat(canonical_root).st_ino,
        ):
            raise BackupRetentionError("backup root changed during binding")
        if owns_lock:
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
        journal_fd = _open_private_retention_file(
            journal_path,
            expected_uid=root_metadata.st_uid,
            expected_gid=root_metadata.st_gid,
        )
        report = {
            "deduplicated": [], "version_pruned": [], "batch_pruned": [],
            "retention_blocked_by_last_copy": [], "events": [],
        }
        with os.fdopen(journal_fd, "r+", encoding="utf-8", closefd=False) as journal:
            deleted_paths = _recover_retention_journal(
                canonical_root, root_fd, journal,
            )
            batches = _scan_backup_tree(canonical_root)
            if any(batch["legacy_requires_inventory"] for batch in batches):
                _load_legacy_retention_inventory(
                    migration_inventory, canonical_root, batches, deleted_paths,
                )
            stream = sorted(
                (batch for batch in batches if batch["environment"] == environment),
                key=lambda batch: (batch["timestamp"], batch["name"]),
            )
            names = [batch["name"] for batch in stream]
            if current_batch_name not in names:
                raise BackupRetentionError(
                    "current backup batch is not a valid published batch"
                )
            by_name = {batch["name"]: batch for batch in stream}
            current_index = names.index(current_batch_name)
            if current_index:
                previous = stream[current_index - 1]
                current = stream[current_index]
                for key in sorted(set(previous["files"]) & set(current["files"])):
                    older = previous["files"][key]
                    newer = current["files"][key]
                    if older["sha256"] == newer["sha256"]:
                        _unlink_retention_file(older, journal, root_fd)
                        report["deduplicated"].append(older["relative"])
                        report["events"].append("deduplicate")
                        del previous["files"][key]

            versions = {}
            for batch in stream:
                for key, record in batch["files"].items():
                    versions.setdefault(key, []).append((batch, record))
            for key in sorted(versions):
                ordered = sorted(
                    versions[key], key=lambda item: (item[0]["timestamp"], item[0]["name"]),
                )
                for batch, record in ordered[:-BACKUP_RETENTION_CAP]:
                    _unlink_retention_file(record, journal, root_fd)
                    report["version_pruned"].append(record["relative"])
                    report["events"].append("version-prune")
                    batch["files"].pop(key, None)

            while len(stream) > BACKUP_RETENTION_CAP:
                removed = False
                for batch in list(stream):
                    blockers = []
                    for key, record in batch["files"].items():
                        if not any(key in other["files"] for other in stream if other is not batch):
                            blockers.append(f"{record['family']}/{record['hostname']}")
                    if blockers:
                        warning = {"batch": batch["name"], "devices": sorted(blockers)}
                        if warning not in report["retention_blocked_by_last_copy"]:
                            report["retention_blocked_by_last_copy"].append(warning)
                        continue
                    _delete_retention_batch(batch, journal, root_fd)
                    report["batch_pruned"].append(batch["name"])
                    report["events"].append("batch-prune")
                    stream.remove(batch)
                    by_name.pop(batch["name"], None)
                    removed = True
                    break
                if not removed:
                    break
        return report
    except (OSError, ValueError) as exc:
        if isinstance(exc, BackupRetentionError):
            raise
        raise BackupRetentionError(str(exc)) from exc
    finally:
        if journal_fd is not None:
            os.close(journal_fd)
        if owns_lock:
            os.close(lock_fd)
        os.close(root_fd)


def _write_sensitive_backup_yaml(parent_directory, filename, text):
    """Create one sensitive YAML through a held, private parent directory."""
    if Path(filename).name != filename or not filename.endswith(".yaml"):
        raise ValueError("backup YAML filename is invalid")
    if isinstance(text, (bytes, bytearray, memoryview)):
        raw_bytes = bytes(text)
        if b"\x00" in raw_bytes:
            raise ValueError("backup YAML contains NUL byte")
        try:
            decoded_text = raw_bytes.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise ValueError("backup YAML is not valid UTF-8") from exc
        if not decoded_text.strip():
            raise ValueError("backup YAML is empty")
        payload = raw_bytes
    elif isinstance(text, str):
        if "\x00" in text:
            raise ValueError("backup YAML contains NUL byte")
        if not text.strip():
            raise ValueError("backup YAML is empty")
        try:
            payload = text.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise ValueError("backup YAML is not valid UTF-8") from exc
    else:
        raise ValueError("backup YAML must be UTF-8 text")
    if len(payload) > MAX_YAML_OUTPUT_BYTES:
        raise ValueError("backup YAML exceeds the bounded SSH output limit")
    required = ("O_NOFOLLOW", "O_DIRECTORY", "O_CLOEXEC")
    if any(not hasattr(os, name) for name in required):
        raise RuntimeError("secure backup YAML creation requires openat protections")
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
    directory_fd = os.open(parent_directory, directory_flags)
    try:
        directory_metadata = os.fstat(directory_fd)
        named_metadata = os.stat(parent_directory, follow_symlinks=False)
        if (
            not stat.S_ISDIR(directory_metadata.st_mode)
            or (directory_metadata.st_dev, directory_metadata.st_ino)
            != (named_metadata.st_dev, named_metadata.st_ino)
            or (os.geteuid() != 0 and directory_metadata.st_uid != os.geteuid())
        ):
            raise ValueError("backup YAML parent must be an owned, held directory")
        owner_uid = directory_metadata.st_uid
        owner_gid = directory_metadata.st_gid
        os.fchmod(
            directory_fd, stat.S_IMODE(directory_metadata.st_mode) & 0o700,
        )
        directory_metadata = os.fstat(directory_fd)
        if stat.S_IMODE(directory_metadata.st_mode) != 0o700:
            raise ValueError("backup YAML parent could not be narrowed to 0700")
        flags = (
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW
        )
        descriptor = os.open(filename, flags, 0o600, dir_fd=directory_fd)
        created_identity = None
        try:
            _maybe_fchown_as_root(descriptor, owner_uid, owner_gid)
            os.fchmod(descriptor, 0o600)
            metadata = os.fstat(descriptor)
            created_identity = (metadata.st_dev, metadata.st_ino)
            if (
                not stat.S_ISREG(metadata.st_mode)
                or metadata.st_nlink != 1
                or metadata.st_uid != owner_uid
                or stat.S_IMODE(metadata.st_mode) != 0o600
            ):
                raise ValueError("new backup YAML is not a single-link owned 0600 file")
            view = memoryview(payload)
            while view:
                written = os.write(descriptor, view)
                if written <= 0:
                    raise OSError("short write while creating backup YAML")
                view = view[written:]
            os.fsync(descriptor)
            written_meta = os.fstat(descriptor)
            if written_meta.st_size != len(payload) or written_meta.st_size <= 0:
                raise ValueError("backup YAML written size verification failed")
        except BaseException:
            if created_identity is not None:
                try:
                    current = os.stat(
                        filename, dir_fd=directory_fd, follow_symlinks=False,
                    )
                    if (current.st_dev, current.st_ino) == created_identity:
                        os.unlink(filename, dir_fd=directory_fd)
                        os.fsync(directory_fd)
                except OSError:
                    pass
            raise
        finally:
            os.close(descriptor)
        os.fsync(directory_fd)
        verified_stat = os.stat(filename, dir_fd=directory_fd, follow_symlinks=False)
        if (
            not stat.S_ISREG(verified_stat.st_mode)
            or verified_stat.st_size != len(payload)
            or verified_stat.st_size <= 0
        ):
            raise ValueError("backup YAML post-write receipt verification failed")
    finally:
        os.close(directory_fd)
    return {
        "filename": filename,
        "sha256": hashlib.sha256(payload).hexdigest(),
        "size_bytes": len(payload),
    }


def _create_private_backup_tree(output_root, batch_name):
    """Create a new 0700 batch and its fixed 0700 family directories."""
    if Path(batch_name).name != batch_name:
        raise ValueError("backup batch name is invalid")
    requested_root = Path(output_root)
    if not requested_root.name or requested_root.name in (".", ".."):
        raise ValueError("backup root name is invalid")
    parent = requested_root.parent.resolve(strict=True)
    root = parent / requested_root.name
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
    parent_fd = os.open(parent, flags)
    root_fd = None
    batch_fd = None
    try:
        try:
            root_entry = os.stat(
                requested_root.name, dir_fd=parent_fd, follow_symlinks=False,
            )
        except FileNotFoundError:
            os.mkdir(requested_root.name, 0o700, dir_fd=parent_fd)
            os.fsync(parent_fd)
            root_fd = os.open(requested_root.name, flags, dir_fd=parent_fd)
            parent_metadata = os.fstat(parent_fd)
            _maybe_fchown_as_root(root_fd, parent_metadata.st_uid, parent_metadata.st_gid)
        else:
            if stat.S_ISLNK(root_entry.st_mode):
                root = requested_root.resolve(strict=True)
                root_fd = os.open(root, flags)
                rebound = os.stat(
                    requested_root.name, dir_fd=parent_fd, follow_symlinks=False,
                )
                if (
                    not stat.S_ISLNK(rebound.st_mode)
                    or (root_entry.st_dev, root_entry.st_ino)
                    != (rebound.st_dev, rebound.st_ino)
                    or requested_root.resolve(strict=True) != root
                ):
                    raise ValueError("backup root link changed while being opened")
            else:
                root_fd = os.open(requested_root.name, flags, dir_fd=parent_fd)
        root_metadata = os.fstat(root_fd)
        if not stat.S_ISDIR(root_metadata.st_mode) or (
            os.geteuid() != 0 and root_metadata.st_uid != os.geteuid()
        ):
            raise ValueError("backup root must be an owned real directory")
        owner_uid = root_metadata.st_uid
        owner_gid = root_metadata.st_gid
        os.fchmod(root_fd, stat.S_IMODE(root_metadata.st_mode) & 0o700)
        root_metadata = os.fstat(root_fd)
        if stat.S_IMODE(root_metadata.st_mode) != 0o700:
            raise ValueError("backup root could not be narrowed to 0700")
        os.mkdir(batch_name, 0o700, dir_fd=root_fd)
        batch_fd = os.open(batch_name, flags, dir_fd=root_fd)
        _maybe_fchown_as_root(batch_fd, owner_uid, owner_gid)
        os.fchmod(batch_fd, 0o700)
        batch_metadata = os.fstat(batch_fd)
        if (
            not stat.S_ISDIR(batch_metadata.st_mode)
            or batch_metadata.st_uid != owner_uid
            or stat.S_IMODE(batch_metadata.st_mode) != 0o700
        ):
            raise ValueError("new backup batch is not an owned 0700 directory")
        for family in ("eth", "spx", "ib", "nvl"):
            os.mkdir(family, 0o700, dir_fd=batch_fd)
            family_fd = os.open(family, flags, dir_fd=batch_fd)
            try:
                _maybe_fchown_as_root(family_fd, owner_uid, owner_gid)
                os.fchmod(family_fd, 0o700)
                metadata = os.fstat(family_fd)
                if (
                    not stat.S_ISDIR(metadata.st_mode)
                    or metadata.st_uid != owner_uid
                    or stat.S_IMODE(metadata.st_mode) != 0o700
                ):
                    raise ValueError("new backup family is not an owned 0700 directory")
                os.fsync(family_fd)
            finally:
                os.close(family_fd)
        os.fsync(batch_fd)
        os.fsync(root_fd)
    finally:
        if batch_fd is not None:
            os.close(batch_fd)
        if root_fd is not None:
            os.close(root_fd)
        os.close(parent_fd)
    return str(root / batch_name)


def _stage_private_backup_tree(output_root, final_batch_name):
    """Create an unpublished same-root batch and return it with its final path."""
    parsed = _parse_backup_batch_name(final_batch_name)
    if parsed["legacy_requires_inventory"]:
        raise ValueError("new backup batches must use the canonical suffixed grammar")
    partial_name = f".partial-{secrets.token_hex(16)}"
    staging = Path(_create_private_backup_tree(output_root, partial_name))
    return str(staging), staging.parent / final_batch_name


def _fsync_backup_staging(staging_fd, root_device, *, expected_uid=None):
    """Validate and durably flush a private batch through held descriptors."""
    metadata = os.fstat(staging_fd)
    eff_uid = (
        metadata.st_uid
        if (expected_uid is None and os.geteuid() == 0)
        else (os.geteuid() if expected_uid is None else expected_uid)
    )
    if (
        not stat.S_ISDIR(metadata.st_mode)
        or metadata.st_uid != eff_uid
        or (os.geteuid() != 0 and eff_uid != os.geteuid())
        or metadata.st_dev != root_device or stat.S_IMODE(metadata.st_mode) != 0o700
    ):
        raise BackupRetentionError("backup staging directory is unsafe")
    staging_identity = _retention_identity(metadata)
    children = sorted(os.scandir(staging_fd), key=lambda item: item.name)
    families = {entry.name for entry in children if entry.is_dir(follow_symlinks=False)}
    if families != _BACKUP_FAMILIES:
        raise BackupRetentionError("backup staging families are incomplete or unknown")
    for child in children:
        child_metadata = child.stat(follow_symlinks=False)
        if child_metadata.st_dev != root_device or child_metadata.st_uid != eff_uid:
            raise BackupRetentionError("backup staging child crosses authority")
        if stat.S_ISDIR(child_metadata.st_mode):
            directory_fd = os.open(
                child.name,
                os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
                dir_fd=staging_fd,
            )
            try:
                if _retention_identity(os.fstat(directory_fd)) != _retention_identity(
                    child_metadata
                ):
                    raise BackupRetentionError("backup staging family rebound")
                leaves = sorted(os.scandir(directory_fd), key=lambda item: item.name)
                _validate_backup_leaf_names([leaf.name for leaf in leaves])
                for leaf in leaves:
                    leaf_metadata = leaf.stat(follow_symlinks=False)
                    if (
                        not stat.S_ISREG(leaf_metadata.st_mode) or leaf_metadata.st_nlink != 1
                        or leaf_metadata.st_uid != eff_uid or leaf_metadata.st_dev != root_device
                        or stat.S_IMODE(leaf_metadata.st_mode) != 0o600
                    ):
                        raise BackupRetentionError("backup staging YAML is unsafe")
                    expected = _retention_identity(leaf_metadata)
                    descriptor = os.open(
                        leaf.name, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW,
                        dir_fd=directory_fd,
                    )
                    try:
                        if _retention_identity(os.fstat(descriptor)) != expected:
                            raise BackupRetentionError("backup staging YAML rebound")
                        os.fsync(descriptor)
                        if _retention_identity(os.fstat(descriptor)) != expected:
                            raise BackupRetentionError("backup staging YAML changed")
                    finally:
                        os.close(descriptor)
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        elif stat.S_ISREG(child_metadata.st_mode) and child_metadata.st_nlink == 1:
            expected = _retention_identity(child_metadata)
            descriptor = os.open(
                child.name, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW,
                dir_fd=staging_fd,
            )
            try:
                opened = os.fstat(descriptor)
                if (
                    opened.st_uid != eff_uid
                    or stat.S_IMODE(opened.st_mode) != 0o600
                    or _retention_identity(opened) != expected
                ):
                    raise BackupRetentionError("backup staging metadata is unsafe")
                os.fsync(descriptor)
                if _retention_identity(os.fstat(descriptor)) != expected:
                    raise BackupRetentionError("backup staging metadata changed")
            finally:
                os.close(descriptor)
        else:
            raise BackupRetentionError("backup staging contains an unsafe object")
    os.fsync(staging_fd)
    if not _same_directory_authority(staging_identity, os.fstat(staging_fd)):
        raise BackupRetentionError("backup staging changed while flushing")


def _rename_directory_noreplace(source, destination, *,
                                source_dir_fd=None, destination_dir_fd=None):
    libc = ctypes.CDLL(None, use_errno=True)
    source_bytes = os.fsencode(source)
    destination_bytes = os.fsencode(destination)
    source_parent = -2 if source_dir_fd is None else source_dir_fd
    destination_parent = -2 if destination_dir_fd is None else destination_dir_fd
    if sys.platform == "darwin" and hasattr(libc, "renameatx_np"):
        result = libc.renameatx_np(
            source_parent, source_bytes,
            destination_parent, destination_bytes, 0x00000004,
        )
    elif hasattr(libc, "renameat2"):
        result = libc.renameat2(
            source_parent, source_bytes,
            destination_parent, destination_bytes, 0x00000001,
        )
    else:
        raise RuntimeError("atomic no-replace directory publication is unavailable")
    if result != 0:
        error = ctypes.get_errno()
        if error == errno.EEXIST:
            raise FileExistsError(error, os.strerror(error), str(destination))
        raise OSError(error, os.strerror(error), str(destination))


def _publish_and_retain_backup_batch(output_root, staging, final_batch_name, *,
                                     environment, migration_inventory=None):
    """Publish, deduplicate, and prune while one root lock remains held."""
    requested = Path(output_root)
    canonical_root = requested.resolve(strict=True)
    staging_path = Path(staging).resolve(strict=True)
    if staging_path.parent != canonical_root or not staging_path.name.startswith(".partial-"):
        raise BackupRetentionError("backup staging path is outside the canonical root")
    parsed = _parse_backup_batch_name(final_batch_name)
    if parsed["legacy_requires_inventory"] or parsed["environment"] != environment:
        raise BackupRetentionError("published batch name does not bind the environment")
    final = canonical_root / final_batch_name
    root_fd = os.open(
        canonical_root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
    )
    lock_fd = _open_retention_lock(canonical_root)
    staging_fd = None
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        root_metadata = os.fstat(root_fd)
        if (root_metadata.st_dev, root_metadata.st_ino) != (
            os.lstat(canonical_root).st_dev, os.lstat(canonical_root).st_ino,
        ):
            raise BackupRetentionError("backup root rebound before publication")
        staging_fd = os.open(
            staging_path.name,
            os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
            dir_fd=root_fd,
        )
        staging_identity = _retention_identity(os.fstat(staging_fd))
        _fsync_backup_staging(staging_fd, root_metadata.st_dev, expected_uid=root_metadata.st_uid)
        rebound = os.lstat(canonical_root)
        if (rebound.st_dev, rebound.st_ino) != (
            root_metadata.st_dev, root_metadata.st_ino,
        ):
            raise BackupRetentionError("backup root rebound during staging fsync")
        named_staging = os.stat(
            staging_path.name, dir_fd=root_fd, follow_symlinks=False,
        )
        if _retention_identity(named_staging) != staging_identity:
            raise BackupRetentionError("backup staging name rebound before publication")
        _rename_directory_noreplace(
            staging_path.name, final.name,
            source_dir_fd=root_fd, destination_dir_fd=root_fd,
        )
        published = os.stat(final.name, dir_fd=root_fd, follow_symlinks=False)
        if not _same_directory_authority(staging_identity, published):
            quarantine_names = [
                staging_path.name,
                f".partial-rejected-{secrets.token_hex(16)}",
            ]
            rollback_error = None
            for quarantine_name in quarantine_names:
                try:
                    _rename_directory_noreplace(
                        final.name, quarantine_name,
                        source_dir_fd=root_fd, destination_dir_fd=root_fd,
                    )
                    os.fsync(root_fd)
                    rollback_error = None
                    break
                except FileExistsError as exc:
                    rollback_error = exc
            if rollback_error is not None:
                raise BackupRetentionError(
                    "backup staging rebound and final-name quarantine failed"
                ) from rollback_error
            raise BackupRetentionError("backup staging rebound during publication")
        os.fsync(root_fd)
        report = _apply_backup_retention(
            canonical_root, final_batch_name, environment=environment,
            migration_inventory=migration_inventory, _held_lock_fd=lock_fd,
        )
        report["events"].insert(0, "publish")
        return report
    finally:
        if staging_fd is not None:
            os.close(staging_fd)
        os.close(lock_fd)
        os.close(root_fd)


@contextmanager
def _private_output_text(parent_directory, filename, *, newline=None):
    """Exclusively create one owned 0600 text artifact in a held 0700 batch."""
    if Path(filename).name != filename:
        raise ValueError("backup output filename is invalid")
    directory_fd = os.open(
        parent_directory,
        os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
    )
    descriptor = None
    handle = None
    created_identity = None
    try:
        directory_metadata = os.fstat(directory_fd)
        if (
            not stat.S_ISDIR(directory_metadata.st_mode)
            or (os.geteuid() != 0 and directory_metadata.st_uid != os.geteuid())
            or stat.S_IMODE(directory_metadata.st_mode) != 0o700
        ):
            raise ValueError("backup output parent must be owned 0700")
        owner_uid = directory_metadata.st_uid
        owner_gid = directory_metadata.st_gid
        descriptor = os.open(
            filename,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW,
            0o600,
            dir_fd=directory_fd,
        )
        _maybe_fchown_as_root(descriptor, owner_uid, owner_gid)
        os.fchmod(descriptor, 0o600)
        metadata = os.fstat(descriptor)
        created_identity = (metadata.st_dev, metadata.st_ino)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_nlink != 1
            or metadata.st_uid != owner_uid
            or stat.S_IMODE(metadata.st_mode) != 0o600
        ):
            raise ValueError("new backup output is not owned single-link 0600")
        handle = os.fdopen(descriptor, "w", encoding="utf-8", newline=newline)
        descriptor = None
        yield handle
        handle.flush()
        os.fsync(handle.fileno())
        handle.close()
        handle = None
        os.fsync(directory_fd)
    except BaseException:
        if handle is not None:
            handle.close()
        if descriptor is not None:
            os.close(descriptor)
        if created_identity is not None:
            try:
                current = os.stat(
                    filename, dir_fd=directory_fd, follow_symlinks=False,
                )
                if (current.st_dev, current.st_ino) == created_identity:
                    os.unlink(filename, dir_fd=directory_fd)
                    os.fsync(directory_fd)
            except OSError:
                pass
        raise
    finally:
        os.close(directory_fd)

# ── 交互 ──────────────────────────────────────────────────────────────────────

def _confirm(prompt, default="y"):
    if _AUTO_YES:
        print(prompt + f" {default}（-y 模式自动确认）")
        return default == "y"
    print(prompt + f"（10 秒后自动 {default}）", end=" ", flush=True)
    ready, _, _ = select.select([sys.stdin], [], [], 10)
    if ready:
        ans = sys.stdin.readline().strip().lower()
        return ans not in ("n", "no") if default == "y" else ans in ("y", "yes")
    print(default)
    return default == "y"

def _ask_password(label):
    try:
        pw = getpass.getpass(
            f"{label} SSH/sudo 共用密码"
            "（仅在 SSH 公钥登录且免密 sudo 均可用时才直接回车）："
        )
    except (EOFError, KeyboardInterrupt):
        print()
        return ""
    return pw

# ── CSV 读取 ──────────────────────────────────────────────────────────────────

def _na(val):
    return not val or val.strip().upper() == "NA"


def normalize_mac(value):
    try:
        return device_identity.normalize_mac(str(value or "")).replace(":", "")
    except ValueError:
        return ""


_SN_EXTRA_PLACEHOLDERS = frozenset(
    {
        "UNKNOWN",
        "NA",
        "N/A",
        "NONE",
        "NULL",
        "TBD",
        "DEFAULT",
        "DEFAULT STRING",
        "DEFAULT_STRING",
        "DEFAULT-STRING",
        "TO BE FILLED BY O.E.M.",
        "NOT SPECIFIED",
        "NOT_SPECIFIED",
        "NOT-SPECIFIED",
        "UNSPECIFIED",
        "PLACEHOLDER",
        "-",
        "TODO",
        "DUMMY",
        "EXAMPLE",
        "TEST",
    }
)


def _normalize_strict_observed_sn(value) -> str:
    cleaned = str(value or "").strip()
    if not cleaned or cleaned.upper() in _SN_EXTRA_PLACEHOLDERS:
        return ""
    try:
        return device_identity.normalize_sn(cleaned, allow_empty=False)
    except ValueError:
        return ""

def _fallback_fmt(hostname):
    """无 type 列时的兜底判断：主机名前缀 ib → ib，nv/nvl → nvl，否则 → eth。"""
    hn = hostname.strip().lower()
    if hn.startswith("ib"):
        return "ib"
    if hn.startswith("nv"):
        return "nvl"
    return "eth"


def _backup_category(fmt):
    """Map CSV device type to the stable backup directory contract."""
    return _platform_password_slot(fmt) if fmt in {"spx_leaf", "spx_spine", "eth_spx", "air"} else fmt

def _load_committed_inventory_selection(path):
    """Return `(effective_bytes, identity_by_hostname)` when `path` belongs to a committed project."""
    csv_path = Path(path)
    resolved_csv = csv_path.resolve(strict=False)
    project_dir = resolved_csv.parent
    committed = any(
        os.path.lexists(project_dir / "99-output-ztp" / marker)
        for marker in ("current-release.json", "current")
    )
    if not committed:
        return None, None
    tools_dir = os.path.join(HTTP_ROOT, "tools")
    if tools_dir not in sys.path:
        sys.path.insert(0, tools_dir)
    from project_contract import release_inventory_for_csv

    selected = release_inventory_for_csv(csv_path)
    if selected is None:
        return None, None
    return selected.effective_payload, selected.identity_by_hostname


class _InventoryDeviceRow(dict):
    """Inventory device dict carrying start-of-round source CSV path & identity snapshot."""

    __slots__ = ("_source_csv_path", "_initial_effective_id", "_initial_raw_id")


def _canonical_identity_tuple(sn_value, eth0_mac_value, eth1_mac_value):
    sn_clean = _normalize_strict_observed_sn(sn_value) if sn_value else ""
    if not sn_clean and sn_value:
        try:
            sn_clean = device_identity.normalize_sn(str(sn_value or ""), allow_empty=True)
        except ValueError:
            sn_clean = str(sn_value or "").strip().upper()
    return (
        sn_clean,
        normalize_mac(eth0_mac_value),
        normalize_mac(eth1_mac_value),
    )


def _snapshot_raw_csv_identities(path):
    if devices_csv is None or not os.path.isfile(path):
        return None
    try:
        raw_map = {}
        for drow in devices_csv.read_columns(path, strict_config_method=False):
            is_air = str(drow.type or "").strip().casefold() == "air"
            raw_map[(is_air, drow.hostname.casefold())] = _canonical_identity_tuple(
                drow.sn, drow.eth0_mac, drow.eth1_mac,
            )
        return raw_map
    except (OSError, ValueError, csv.Error):
        return None


def load_devices_csv(path):
    """
    返回设备列表，每条含所有字段用于后续输出 CSV。

    设备类型判断优先级：
      1. 表头含 type 列 → 读每行的 type 值（eth / ib）
      2. 无 type 列 → 用表头兜底（lo_ip 存在 → eth，否则 ib）

    统一列结构（cols 0-9）：
      hostname, template, eth0_ip, eth0_pfx, eth0_gw, eth0_mac,
      eth1_ip,  eth1_pfx, eth1_gw, eth1_mac
    type 列可放在表头任意位置。
    """
    import io as _io

    effective_bytes, projected_identities = _load_committed_inventory_selection(path)
    raw_identities_by_key = _snapshot_raw_csv_identities(path)
    sn_by_host = {}
    if devices_csv is not None:
        try:
            dcsv_source = effective_bytes if effective_bytes is not None else path
            for drow in devices_csv.read_columns(dcsv_source, strict_config_method=False):
                sn_by_host[drow.hostname.casefold()] = drow.sn
        except ValueError as exc:
            msg = str(exc)
            if any(tok in msg for tok in ("sn", "全局唯一性冲突", "source metadata", "扩展列", "未知列")):
                raise

    devices = []
    seen_hostnames = {}
    seen_sns = {}
    stream_ctx = (
        _io.StringIO(effective_bytes.decode("utf-8-sig", errors="strict"))
        if effective_bytes is not None
        else open(path, newline="", encoding="utf-8-sig")
    )
    with stream_ctx as f:
        reader = csv.reader(f)
        header = next(reader, [])
        h_lower = [c.strip().lower() for c in header]
        if devices_csv is not None:
            hdr_ctx = devices_csv.parse_device_base_header(
                h_lower, min_base_columns=(11 if "eth1_ip" in h_lower else 7),
            )
            bidx = hdr_ctx["base_indices"]
            ext_idx = hdr_ctx["extension_indices"]
        else:
            if tuple(h_lower[:len(_EXPECTED_DEVICE_CORE_PREFIX)]) != _EXPECTED_DEVICE_CORE_PREFIX:
                raise ValueError(
                    "devices_config.csv 前 7 列顺序必须为："
                    + ",".join(_EXPECTED_DEVICE_CORE_PREFIX)
                )
            bidx = {
                "hostname": 0, "type": 1, "template": 2,
                "eth0_ip": 3, "eth0_netmask": 4, "eth0_gw": 5, "eth0_mac": 6,
            }
            if "eth1_ip" in h_lower:
                e1 = h_lower.index("eth1_ip")
                if tuple(h_lower[e1:e1 + 4]) != ("eth1_ip", "netmask", "eth1_gw", "eth1_mac"):
                    raise ValueError(
                        "devices_config.csv 中 eth1_ip 后必须依次为 netmask,eth1_gw,eth1_mac"
                    )
                bidx.update({
                    "eth1_ip": e1, "eth1_netmask": e1 + 1,
                    "eth1_gw": e1 + 2, "eth1_mac": e1 + 3,
                })
            ext_idx = {"sn": h_lower.index("sn")} if "sn" in h_lower else {}
        hn_col = bidx["hostname"]
        type_col = bidx.get("type")
        eth0_ip_col = bidx["eth0_ip"]
        eth0_pfx_col = bidx["eth0_netmask"]
        eth0_gw_col = bidx["eth0_gw"]
        eth0_mac_col = bidx["eth0_mac"]
        eth1_col = bidx.get("eth1_ip")
        eth1_pfx_col = bidx.get("eth1_netmask")
        eth1_gw_col = bidx.get("eth1_gw")
        eth1_mac_col = bidx.get("eth1_mac")
        sn_col = ext_idx.get("sn")
        svi_cols = [i for i, name in enumerate(h_lower) if name == "svi_ip"]
        min_switch_cols = eth0_mac_col + 1

        for lineno, raw in enumerate(reader, start=2):
            row = [c.strip() for c in raw]
            if not any(row):
                continue
            early_fmt = row[type_col].strip().lower() if (type_col is not None and len(row) > type_col) else ""
            if early_fmt not in _NON_SWITCH_TYPES and len(row) < min_switch_cols:
                raise ValueError(
                    f"{os.path.basename(path)} 第 {lineno} 行列数不足（{len(row)} < {min_switch_cols}）"
                )
            def _col(i):
                return "" if i is None or len(row) <= i or _na(row[i]) else row[i].strip()

            def _mac_col(i, field_name):
                raw_val = "" if i is None or len(row) <= i else row[i].strip()
                try:
                    return device_identity.normalize_mac(raw_val)
                except ValueError as exc:
                    raise ValueError(
                        f"{os.path.basename(path)} 第 {lineno} 行 "
                        f"{field_name}={raw_val!r} 无效"
                    ) from exc

            hostname = _col(hn_col)
            eth0_ip  = _col(eth0_ip_col)
            eth1_ip  = _col(eth1_col) if eth1_col is not None else ""
            alternate_ssh_ips = []
            try:
                eth0_network = ipaddress.ip_interface(
                    f"{eth0_ip}/{_col(eth0_pfx_col)}"
                ).network
            except ValueError:
                eth0_network = None
            if eth0_network is not None:
                for index in svi_cols:
                    candidate = _col(index)
                    if not candidate:
                        continue
                    try:
                        address = ipaddress.ip_address(candidate)
                    except ValueError:
                        continue
                    if address in eth0_network and str(address) != eth0_ip:
                        alternate_ssh_ips.append(str(address))

            # 三者都空则跳过
            if not hostname and not eth0_ip and not eth1_ip:
                continue

            # hostname 缺失时用 IP 作为标识符
            if not hostname:
                hostname = eth0_ip or eth1_ip
            if not _SAFE_HOSTNAME_RE.fullmatch(hostname):
                raise ValueError(
                    f"{os.path.basename(path)} 第 {lineno} 行 hostname 含不安全字符："
                    f"{hostname!r}"
                )
            hostname_key = hostname.casefold()
            if hostname_key in seen_hostnames:
                raise ValueError(
                    f"{os.path.basename(path)} 第 {lineno} 行 hostname 与第 "
                    f"{seen_hostnames[hostname_key]} 行重复：{hostname!r}"
                )
            seen_hostnames[hostname_key] = lineno

            # 判断设备类型
            if type_col is not None and len(row) > type_col:
                fmt = row[type_col].strip().lower()
                if fmt in _NON_SWITCH_TYPES:
                    continue
                if fmt not in ("eth", "eth_spx", "spx", "spx_leaf", "spx_spine", "air", "ib", "nvl"):
                    raise ValueError(
                        f"{os.path.basename(path)} 第 {lineno} 行 type={fmt!r} 无效"
                    )
            else:
                fmt = _fallback_fmt(hostname)

            proj_ident = (
                projected_identities.get(hostname_key)
                if isinstance(projected_identities, dict)
                else None
            )
            sn_val = sn_by_host.get(hostname_key, "")
            if not sn_val and isinstance(proj_ident, dict) and proj_ident.get("sn"):
                sn_val = device_identity.normalize_sn(proj_ident["sn"], allow_empty=True)
            if sn_col is not None and not sn_val and len(row) > sn_col:
                sn_val = device_identity.normalize_sn(row[sn_col], allow_empty=True)
            if sn_val:
                if sn_val in seen_sns:
                    raise ValueError(
                        f"{os.path.basename(path)} 第 {lineno} 行 [{hostname}] sn={sn_val!r} "
                        f"与第 {seen_sns[sn_val]} 行重复"
                    )
                seen_sns[sn_val] = lineno

            row_eth0_mac = _mac_col(eth0_mac_col, "eth0_mac")
            if not row_eth0_mac and isinstance(proj_ident, dict) and proj_ident.get("eth0_mac"):
                row_eth0_mac = device_identity.normalize_mac(proj_ident["eth0_mac"])
            row_eth1_mac = _mac_col(eth1_mac_col, "eth1_mac") if eth1_col is not None else ""
            if not row_eth1_mac and isinstance(proj_ident, dict) and proj_ident.get("eth1_mac"):
                row_eth1_mac = device_identity.normalize_mac(proj_ident["eth1_mac"])

            dev_entry = _InventoryDeviceRow({
                "hostname": hostname,
                "fmt":      fmt,
                "eth0_ip":  eth0_ip,
                "eth0_pfx": _col(eth0_pfx_col),
                "eth0_gw":  _col(eth0_gw_col),
                "eth0_mac": row_eth0_mac,
                "sn":       sn_val,
                "eth1_ip":  eth1_ip,
                "eth1_pfx": _col(eth1_pfx_col) if eth1_col is not None else "",
                "eth1_gw":  _col(eth1_gw_col) if eth1_col is not None else "",
                "eth1_mac": row_eth1_mac,
                "has_eth1": bool(eth1_ip),
                "alternate_ssh_ips": list(dict.fromkeys(alternate_ssh_ips)),
            })
            dev_entry._source_csv_path = os.fspath(path)
            dev_entry._initial_effective_id = _canonical_identity_tuple(sn_val, row_eth0_mac, row_eth1_mac)
            dev_entry._initial_raw_id = (
                raw_identities_by_key.get((fmt == "air", hostname_key))
                if raw_identities_by_key is not None
                else None
            )
            devices.append(dev_entry)
    # AIR rows contain identity/address data but intentionally omit generated
    # SVI configuration.  Pair by the shared eth0 IP and inherit the Production
    # row's same-subnet transport alternatives.
    prod_alternates = {
        dev["eth0_ip"]: dev["alternate_ssh_ips"]
        for dev in devices
        if dev["fmt"] in {"eth", "eth_spx", "spx", "spx_leaf", "spx_spine"}
        and dev["eth0_ip"] and dev["alternate_ssh_ips"]
    }
    for dev in devices:
        if dev["fmt"] == "air" and not dev["alternate_ssh_ips"]:
            dev["alternate_ssh_ips"] = list(prod_alternates.get(dev["eth0_ip"], ()))
    return devices


def _active_project_air_json():
    """The active project's AIR json (I-031 fixed name); None when no project is active (R-016 §5.1).

    The project is DAY0-Prepare/activate-project's: the inventory link may resolve outside the project
    (R-014 第 3 条), so its directory never names the project.  project_contract is imported here, not at
    module level: only AIR collection needs it, and prod collection keeps importing just its ztp/ siblings.
    """
    tools = os.path.join(HTTP_ROOT, "tools")
    if tools not in sys.path:
        sys.path.insert(0, tools)
    from project_contract import active_project_dir

    project = active_project_dir(HTTP_ROOT)
    return None if project is None else project / "99-output-p2p" / "p2p-air.json"


def load_dynamic_air_backup_devices(
    inventory_path,
    leases_path="/var/lib/dhcp/dhcpd.leases",
):
    """Adapt resolved AIR-only DHCP identities to the backup device shape (AIR json: the active project's)."""
    resolved = []
    warnings = []
    air_json = _active_project_air_json()
    if air_json is None:
        return resolved, ["没有激活的项目（DAY0-Prepare/activate-project），没有 AIR 拓扑可读"]
    for runtime in dynamic_air_devices(
        Path(inventory_path), air_json=air_json, leases=Path(leases_path),
    ):
        hostname = str(runtime.get("hostname") or "")
        ip = str(runtime.get("ip") or "")
        issue = str(runtime.get("issue") or "")
        if not ip:
            warnings.append(
                f"{hostname} ({runtime.get('mac') or 'MAC unknown'}) "
                + (issue or f"没有 active DHCP lease（{leases_path}）")
            )
            continue
        resolved.append({
            "hostname": hostname,
            "fmt": "air",
            "eth0_ip": ip,
            "eth0_pfx": "",
            "eth0_gw": "",
            "eth0_mac": str(runtime.get("mac") or ""),
            "eth1_ip": "",
            "eth1_pfx": "",
            "eth1_gw": "",
            "eth1_mac": "",
            "has_eth1": False,
            "alternate_ssh_ips": [],
            "dynamic_dhcp": True,
            "address_source": str(runtime.get("address_source") or "dhcp-lease"),
        })
    return resolved, warnings


def apply_static_air_lease_fallbacks(
    devices, inventory_path, leases_path="/var/lib/dhcp/dhcpd.leases",
):
    """Add a promoted AIR device's old lease as a MAC-verified transport (AIR json: the active project's)."""
    air_json = _active_project_air_json()
    if air_json is None:
        return
    by_name = {
        dev["hostname"].casefold(): dev for dev in devices if dev["fmt"] == "air"
    }
    by_mac = {
        normalize_mac(dev.get("eth0_mac")): dev for dev in devices
        if dev["fmt"] == "air" and normalize_mac(dev.get("eth0_mac"))
    }
    for transition in static_air_lease_fallbacks(
        Path(inventory_path), air_json=air_json, leases=Path(leases_path),
    ):
        dev = (
            by_name.get(str(transition.get("hostname") or "").casefold())
            or by_mac.get(str(transition.get("mac_plain") or ""))
        )
        lease_ip = str(transition.get("ip") or "").strip()
        if dev is None or not lease_ip:
            continue
        dev["transition_ssh_ips"] = [lease_ip]
        dev["alternate_ssh_ips"] = list(dict.fromkeys([
            *dev.get("alternate_ssh_ips", []), lease_ip,
        ]))

# ── SSH 工具 ──────────────────────────────────────────────────────────────────

def _cleanup_askpass():
    global _ASKPASS_PATH, _ASKPASS_DIR
    global _ASKPASS_PATH_IDENTITY, _ASKPASS_DIR_IDENTITY
    with _AUTH_LOCK:
        if _ASKPASS_PATH and _ASKPASS_PATH_IDENTITY:
            try:
                metadata = os.lstat(_ASKPASS_PATH)
            except FileNotFoundError:
                metadata = None
            if metadata is not None and (
                metadata.st_dev, metadata.st_ino
            ) == _ASKPASS_PATH_IDENTITY and stat.S_ISREG(metadata.st_mode):
                os.unlink(_ASKPASS_PATH)
        if _ASKPASS_DIR and _ASKPASS_DIR_IDENTITY:
            try:
                metadata = os.lstat(_ASKPASS_DIR)
            except FileNotFoundError:
                metadata = None
            if metadata is not None and (
                metadata.st_dev, metadata.st_ino
            ) == _ASKPASS_DIR_IDENTITY and stat.S_ISDIR(metadata.st_mode):
                try:
                    os.rmdir(_ASKPASS_DIR)
                except OSError:
                    pass
        _ASKPASS_PATH = None
        _ASKPASS_DIR = None
        _ASKPASS_PATH_IDENTITY = None
        _ASKPASS_DIR_IDENTITY = None


def _validated_exec_root():
    configured = os.environ.get("HTTP_ZTP_ASKPASS_TMPDIR")
    if not configured:
        if os.environ.get("HTTP_ZTP_RUNTIME_BACKEND") == "supervisor":
            raise RuntimeError(
                "Supervisor 缺少 HTTP_ZTP_ASKPASS_TMPDIR，拒绝密码认证"
            )
        return None
    root = Path(configured)
    if not root.is_absolute():
        raise ValueError("HTTP_ZTP_ASKPASS_TMPDIR 必须是规范绝对路径")
    try:
        canonical = root.resolve(strict=True)
        metadata = os.lstat(root)
    except OSError as exc:
        raise ValueError("HTTP_ZTP_ASKPASS_TMPDIR 不可用") from exc
    if canonical != root or not stat.S_ISDIR(metadata.st_mode):
        raise ValueError("HTTP_ZTP_ASKPASS_TMPDIR 必须是真实目录，不能是符号链接")
    if stat.S_IMODE(metadata.st_mode) != 0o700:
        raise ValueError("HTTP_ZTP_ASKPASS_TMPDIR 权限必须精确为 0700")
    if metadata.st_uid != os.geteuid():
        raise ValueError("HTTP_ZTP_ASKPASS_TMPDIR 必须由当前有效用户拥有")
    return root


def _ensure_askpass():
    """创建不含密码内容的临时 SSH_ASKPASS helper。"""
    global _ASKPASS_PATH, _ASKPASS_DIR
    global _ASKPASS_PATH_IDENTITY, _ASKPASS_DIR_IDENTITY
    with _AUTH_LOCK:
        if _ASKPASS_PATH:
            try:
                current = os.lstat(_ASKPASS_PATH)
            except FileNotFoundError:
                current = None
            if current is not None and (
                (current.st_dev, current.st_ino) == _ASKPASS_PATH_IDENTITY
                and stat.S_ISREG(current.st_mode)
                and current.st_nlink == 1
                and current.st_uid == os.geteuid()
                and stat.S_IMODE(current.st_mode) == 0o700
            ):
                return _ASKPASS_PATH
            _ASKPASS_PATH = None
            _ASKPASS_DIR = None
            _ASKPASS_PATH_IDENTITY = None
            _ASKPASS_DIR_IDENTITY = None
        root = _validated_exec_root()
        private = tempfile.mkdtemp(
            prefix="ztp-backup-askpass-",
            dir=None if root is None else str(root),
        )
        os.chmod(private, 0o700)
        directory_metadata = os.lstat(private)
        if (
            not stat.S_ISDIR(directory_metadata.st_mode)
            or stat.S_IMODE(directory_metadata.st_mode) != 0o700
            or directory_metadata.st_uid != os.geteuid()
        ):
            os.rmdir(private)
            raise RuntimeError("SSH_ASKPASS 私有目录身份验证失败")
        path = os.path.join(private, "askpass.py")
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW
        fd = os.open(path, flags, 0o700)
        try:
            helper = b'''#!/usr/bin/env python3
import os
import stat
import sys

try:
    path = os.environ["ZTP_BACKUP_PASSWORD_FIFO"]
    expected = (
        int(os.environ["ZTP_BACKUP_FIFO_DEV"]),
        int(os.environ["ZTP_BACKUP_FIFO_INO"]),
    )
    before = os.lstat(path)
    if (
        not stat.S_ISFIFO(before.st_mode)
        or stat.S_IMODE(before.st_mode) != 0o600
        or before.st_uid != os.geteuid()
        or before.st_nlink != 1
        or (before.st_dev, before.st_ino) != expected
    ):
        raise RuntimeError("password FIFO identity changed")
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOFOLLOW
    descriptor = os.open(path, flags)
    try:
        opened = os.fstat(descriptor)
        if (
            not stat.S_ISFIFO(opened.st_mode)
            or stat.S_IMODE(opened.st_mode) != 0o600
            or opened.st_uid != os.geteuid()
            or opened.st_nlink != 1
            or (opened.st_dev, opened.st_ino) != expected
        ):
            raise RuntimeError("password FIFO opened identity changed")
        payload = b""
        while b"\\n" not in payload and len(payload) <= 1025:
            try:
                chunk = os.read(descriptor, 1025 - len(payload))
            except BlockingIOError:
                continue
            if not chunk:
                break
            payload += chunk
    finally:
        os.close(descriptor)
    if not payload.endswith(b"\\n") or payload.count(b"\\n") != 1:
        raise RuntimeError("invalid password FIFO payload")
    sys.stdout.buffer.write(payload)
except Exception:
    raise SystemExit(1)
'''
            view = memoryview(helper)
            while view:
                view = view[os.write(fd, view):]
        finally:
            os.close(fd)
        os.chmod(path, 0o700)
        helper_metadata = os.lstat(path)
        if (
            not stat.S_ISREG(helper_metadata.st_mode)
            or stat.S_IMODE(helper_metadata.st_mode) != 0o700
            or helper_metadata.st_uid != os.geteuid()
            or helper_metadata.st_nlink != 1
        ):
            os.unlink(path)
            os.rmdir(private)
            raise RuntimeError("SSH_ASKPASS helper 身份验证失败")
        _ASKPASS_DIR = private
        _ASKPASS_DIR_IDENTITY = (
            directory_metadata.st_dev, directory_metadata.st_ino,
        )
        _ASKPASS_PATH = path
        _ASKPASS_PATH_IDENTITY = (
            helper_metadata.st_dev, helper_metadata.st_ino,
        )
        atexit.register(_cleanup_askpass)
        return path


MAX_SSH_OUTPUT_BYTES = 64 * 1024
MAX_YAML_OUTPUT_BYTES = 64 * 1024 * 1024
_SSH_TLS = local()


def _bounded_ssh_text(value):
    payload = (value or "").encode("utf-8", errors="replace")
    if len(payload) <= MAX_SSH_OUTPUT_BYTES:
        return value or "", False
    marker = b"\n[output truncated]\n"
    kept = payload[:MAX_SSH_OUTPUT_BYTES - len(marker)] + marker
    return kept.decode("utf-8", errors="replace"), True


def _kill_ssh_group(process):
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except (OSError, ProcessLookupError):
        try:
            process.kill()
        except (OSError, ProcessLookupError):
            pass


def _drain_ssh_process(process, stdin_text, timeout):
    """Retain at most MAX_SSH_OUTPUT_BYTES per stream while enforcing a wall."""
    if process.stdin is not None:
        try:
            if stdin_text is not None:
                payload = stdin_text.encode("utf-8")
                view = memoryview(payload)
                while view:
                    view = view[os.write(process.stdin.fileno(), view):]
        except BrokenPipeError:
            pass
        finally:
            process.stdin.close()

    streams = {process.stdout: bytearray(), process.stderr: bytearray()}
    selector = selectors.DefaultSelector()
    overflow = False
    timed_out = False
    deadline = time.monotonic() + timeout
    try:
        for stream in streams:
            os.set_blocking(stream.fileno(), False)
            selector.register(stream, selectors.EVENT_READ)
        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                break
            events = selector.select(min(0.1, remaining))
            for key, _mask in events:
                stream = key.fileobj
                try:
                    chunk = os.read(stream.fileno(), 8192)
                except BlockingIOError:
                    continue
                if not chunk:
                    selector.unregister(stream)
                    continue
                retained = streams[stream]
                available = MAX_SSH_OUTPUT_BYTES - len(retained)
                if available > 0:
                    retained.extend(chunk[:available])
                if len(chunk) > available:
                    overflow = True
            if overflow:
                break
    finally:
        selector.close()
    return bytes(streams[process.stdout]), bytes(streams[process.stderr]), (
        "overflow" if overflow else "timeout" if timed_out else None
    )


_BOUNDED_SOURCE_SHA256 = {
    "_bounded_process.py": "3ec254c596423a0fc93ef895f6226c62584672ec37a878c068524b30f30d221e",
    "_bounded_process_launcher.py": "2ef142cf049d1496d8d5321015529592576d6a724c4b9c6b5b50c5c551a8c1fa",
}


def _read_bounded_source(name):
    if name not in {"_bounded_process.py", "_bounded_process_launcher.py"}:
        raise ValueError("unrecognized fixed bounded-process source")
    path = Path(__file__).resolve(strict=True).parent.parent / "tools" / name
    fields = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_uid", "st_gid",
              "st_size", "st_mtime_ns", "st_ctime_ns")
    first = path.lstat()
    def unsafe(reason):
        return ValueError(
            f"unsafe fixed bounded-process source: {path} owner={first.st_uid} "
            f"euid={os.geteuid()} reason={reason}"
        )

    if not stat.S_ISREG(first.st_mode):
        raise unsafe("type")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    primary = None
    closing = None
    payload = None
    try:
        held = os.fstat(fd)
        if not stat.S_ISREG(held.st_mode) or held.st_nlink != 1:
            raise unsafe("type-or-links")
        if held.st_uid not in {0, os.geteuid()}:
            raise unsafe("owner")
        if held.st_mode & 0o022:
            raise unsafe("permissions")
        if not 0 < held.st_size <= 256 * 1024:
            raise unsafe("size")
        parts = []
        total = 0
        while True:
            part = os.read(fd, 65536)
            if not part:
                break
            total += len(part)
            if total > 256 * 1024:
                raise ValueError("fixed bounded-process source exceeds bound")
            parts.append(part)
        last_held = os.fstat(fd)
        last_named = path.lstat()
        rows = [tuple(getattr(s, key) for key in fields)
                for s in (first, held, last_held, last_named)]
        payload = b"".join(parts)
        if (rows != [rows[0]] * 4
                or hashlib.sha256(payload).hexdigest() != _BOUNDED_SOURCE_SHA256[name]):
            raise unsafe("identity-or-digest")
    except BaseException as error:
        primary = error
    finally:
        try:
            os.close(fd)
        except BaseException as error:
            closing = error
    if closing is not None:
        if primary is None:
            raise closing
        # Best effort only: absent metadata means NOT_CAPTURED, never an empty
        # success assertion. No secondary ordinary error replaces original NI.
        try:
            primary.bounded_source_cleanup_errors = (closing,)
        except BaseException as attachment:
            if isinstance(primary, Exception) and not isinstance(attachment, Exception):
                if not isinstance(closing, Exception):
                    raise closing
                raise attachment
        if isinstance(primary, Exception) and not isinstance(closing, Exception):
            raise closing
    if primary is not None:
        raise primary
    return payload


def _verify_bounded_sources():
    if (type(_BOUNDED_SOURCE_SHA256) is not dict
            or set(_BOUNDED_SOURCE_SHA256) != {"_bounded_process.py", "_bounded_process_launcher.py"}):
        raise ValueError("fixed bounded-process source map changed")
    return {name: _read_bounded_source(name)
            for name in ("_bounded_process.py", "_bounded_process_launcher.py")}


def _load_bounded_process():
    sources = _verify_bounded_sources()
    path = Path(__file__).resolve(strict=True).parent.parent / "tools" / "_bounded_process.py"
    module = types.ModuleType("_http_backup_bounded_pending")
    # Temporary dataclass-definition registration only. Distinct live objects
    # have distinct ids, so concurrent collector imports never replace one
    # another's slot. No mainthread/signal/preexec/sys.path operation.
    name = "_http_backup_bounded_" + str(id(module))
    if name in sys.modules:
        raise ValueError("fixed bounded-process module slot occupied")
    module.__name__ = name
    module.__file__ = str(path)
    module.__package__ = ""
    sys.modules[name] = module
    primary = None
    try:
        exec(compile(sources["_bounded_process.py"], str(path), "exec"), module.__dict__)
    except BaseException as error:
        primary = error
    finally:
        if sys.modules.get(name) is module:
            del sys.modules[name]
        elif primary is None:
            primary = ValueError("fixed bounded-process module identity lost")
    if primary is not None:
        raise primary
    return module


# Load once during collector initialization, before its worker pool. Every
# later command still rereads and hashes both fixed source originals.
_BOUNDED_PROCESS = _load_bounded_process()
_BOUNDED_PROCESS_YAML = _load_bounded_process()
_BOUNDED_PROCESS_YAML.OUTPUT_LIMIT = MAX_YAML_OUTPUT_BYTES


def _run_bounded_process(argv, timeout, env=None, stdin_text=None, *, max_output_bytes=None):
    _verify_bounded_sources()
    limit = MAX_SSH_OUTPUT_BYTES if max_output_bytes is None else int(max_output_bytes)
    if limit == MAX_SSH_OUTPUT_BYTES:
        backend_module = _BOUNDED_PROCESS
    else:
        cached_yaml = globals().get("_BOUNDED_PROCESS_YAML")
        if cached_yaml is not None and getattr(cached_yaml, "OUTPUT_LIMIT", None) == limit:
            backend_module = cached_yaml
        else:
            backend_module = _load_bounded_process()
            backend_module.OUTPUT_LIMIT = limit
    observed = backend_module.run_bounded_anchored(
        argv, timeout, env=env, stdin_text=stdin_text,
    )
    stdout_bytes, stderr_bytes = observed.stdout, observed.stderr
    stop_reason = observed.stop_reason
    try:
        stdout = stdout_bytes.decode("utf-8")
        stdout_utf8_valid = True
    except UnicodeDecodeError:
        stdout = stdout_bytes.decode("utf-8", errors="ignore")
        stdout_utf8_valid = False
    stderr = stderr_bytes.decode("utf-8", errors="ignore")
    if stop_reason == "overflow":
        returncode = 125
        marker = f"\n[output exceeded {limit}-byte limit]".encode("ascii")
        stdout = (stdout_bytes[:limit - len(marker)] + marker).decode("utf-8", errors="ignore")
        stderr = (stderr_bytes[:limit - len(marker)] + marker).decode("utf-8", errors="ignore")
    elif stop_reason == "timeout":
        returncode = 124
        if not stderr:
            stderr = f"timeout after {timeout}s"
    else:
        returncode = observed.returncode
    completed = subprocess.CompletedProcess(argv, returncode, stdout, stderr)
    completed.stdout_utf8_valid = stdout_utf8_valid
    completed.raw_stdout_bytes_len = len(stdout_bytes)
    return completed


def _bound_executable(name, path_value, identity_value, environment=None):
    if path_value is None:
        search_path = (environment or os.environ).get("PATH")
        located = shutil.which(name, path=search_path)
        if not located:
            raise RuntimeError(f"找不到所需 executable: {name}")
        path = Path(located).resolve(strict=True)
        metadata = os.lstat(path)
        if not stat.S_ISREG(metadata.st_mode) or not os.access(path, os.X_OK):
            raise RuntimeError(f"{name} executable 不安全或不可执行")
        return str(path), (metadata.st_dev, metadata.st_ino)
    metadata = os.lstat(path_value)
    if (
        not stat.S_ISREG(metadata.st_mode)
        or (metadata.st_dev, metadata.st_ino) != identity_value
        or Path(path_value).resolve(strict=True) != Path(path_value)
        or not os.access(path_value, os.X_OK)
    ):
        raise RuntimeError(f"已绑定的 {name} executable 身份发生变化")
    return path_value, identity_value


def _ssh_binary(environment=None):
    global _SSH_BINARY, _SSH_BINARY_IDENTITY
    _SSH_BINARY, _SSH_BINARY_IDENTITY = _bound_executable(
        "ssh", _SSH_BINARY, _SSH_BINARY_IDENTITY, environment,
    )
    return _SSH_BINARY


def _ssh_keyscan_binary(environment=None):
    global _SSH_KEYSCAN_BINARY, _SSH_KEYSCAN_BINARY_IDENTITY
    _SSH_KEYSCAN_BINARY, _SSH_KEYSCAN_BINARY_IDENTITY = _bound_executable(
        "ssh-keyscan", _SSH_KEYSCAN_BINARY, _SSH_KEYSCAN_BINARY_IDENTITY,
        environment,
    )
    return _SSH_KEYSCAN_BINARY


def _require_known_hosts_command_support():
    global _KNOWN_HOSTS_COMMAND_EVIDENCE
    if _KNOWN_HOSTS_COMMAND_EVIDENCE is not None:
        _ssh_binary()
        return _KNOWN_HOSTS_COMMAND_EVIDENCE
    binary = _ssh_binary()
    version_result = _run_bounded_process([binary, "-V"], 5)
    probe_result = _run_bounded_process(
        [
            binary, "-G", "-F", "/dev/null", "-o",
            "KnownHostsCommand=/usr/bin/printf %%s\\n example.invalid",
            "example.invalid",
        ],
        5,
    )
    version = (version_result.stderr or version_result.stdout).strip().splitlines()
    evidence = version[0] if version else "OpenSSH version unknown"
    if (
        version_result.returncode != 0
        or probe_result.returncode != 0
        or "bad configuration option" in probe_result.stderr.casefold()
    ):
        raise RuntimeError(
            "SSH client 不支持 KnownHostsCommand；需要 OpenSSH 8.5 或更高版本；"
            f"检测版本：{evidence}"
        )
    _KNOWN_HOSTS_COMMAND_EVIDENCE = evidence
    return evidence


def _trusted_known_hosts_command_helper():
    helper = Path("/usr/bin/printf")
    current = helper
    while True:
        metadata = os.lstat(current)
        if current == helper:
            if (
                not stat.S_ISREG(metadata.st_mode)
                or stat.S_IMODE(metadata.st_mode) & 0o111 == 0
                or not os.access(current, os.X_OK)
            ):
                raise ValueError("KnownHostsCommand helper 必须是可执行 regular file")
        elif not stat.S_ISDIR(metadata.st_mode):
            raise ValueError("KnownHostsCommand helper 祖先必须是真实目录")
        if metadata.st_uid != 0 or stat.S_IMODE(metadata.st_mode) & 0o022:
            raise ValueError(
                "KnownHostsCommand helper 及祖先必须 root-owned 且组/其他不可写"
            )
        if current.resolve(strict=True) != current:
            raise ValueError("KnownHostsCommand helper 及祖先不能是符号链接")
        if current == current.parent:
            break
        current = current.parent
    return str(helper)


def _operator_key_options():
    """Use the same validated project operator directory for probe and reads."""
    if os.geteuid() != 0 or os.environ.get("HTTP_ZTP_ROOT_PARENT") != "1":
        return []
    home = Path(os.environ.get("HTTP_ZTP_OPERATOR_SSH_HOME", ""))
    ssh = home / ".ssh"
    if not home.is_absolute() or str(ssh) != os.environ.get("HTTP_ZTP_SSH_IDENTITY_DIR"):
        return []
    try:
        owner = home.lstat()
        directory = ssh.lstat()
        if (not stat.S_ISDIR(owner.st_mode) or not stat.S_ISDIR(directory.st_mode)
                or directory.st_uid != owner.st_uid or directory.st_mode & 0o022):
            return []
    except OSError:
        return []
    keys = []
    for name in ("id_ed25519", "id_rsa"):
        path = ssh / name
        try:
            info = path.lstat()
        except OSError:
            continue
        if (stat.S_ISREG(info.st_mode) and info.st_uid == owner.st_uid
                and not info.st_mode & 0o077 and os.access(path, os.R_OK)):
            keys.extend(["-i", str(path)])
    return ["-o", "IdentitiesOnly=yes", *keys] if keys else []


def _run_ssh(user, ip, cmd, timeout, extra_opts, env=None, stdin_text=None):
    keys = _operator_key_options() if extra_opts == _KEY_AUTH_OPTS else []
    argv = [_ssh_binary(env), "-C"] + SSH_OPTS + keys + extra_opts + [f"{user}@{ip}", cmd]
    max_out = getattr(_SSH_TLS, "max_output_bytes", None)
    if max_out is None:
        return _run_bounded_process(argv, timeout, env=env, stdin_text=stdin_text)
    return _run_bounded_process(
        argv, timeout, env=env, stdin_text=stdin_text, max_output_bytes=max_out,
    )


@contextmanager
def _password_ssh_env(password):
    if not isinstance(password, str) or password == "":
        raise ValueError("credentials_required_after_restart: empty password login probe is forbidden")
    payload = password.encode("utf-8") + b"\n"
    if len(payload) > MAX_PASSWORD_BYTES + 1:
        raise ValueError("密码超过 1024 bytes")
    if any(marker in password for marker in ("\x00", "\r", "\n")):
        raise ValueError("密码不能包含 NUL 或换行")
    helper = _ensure_askpass()
    private = Path(helper).parent
    fifo = None
    descriptor = -1
    identity = None
    try:
        for _attempt in range(100):
            candidate = private / ("password-" + secrets.token_hex(16) + ".fifo")
            try:
                os.mkfifo(candidate, 0o600)
                fifo = candidate
                break
            except FileExistsError:
                continue
        if fifo is None:
            raise RuntimeError("无法分配唯一密码 FIFO")
        initial = os.lstat(fifo)
        flags = os.O_RDWR | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOFOLLOW
        descriptor = os.open(fifo, flags)
        os.fchmod(descriptor, 0o600)
        opened = os.fstat(descriptor)
        if (
            not stat.S_ISFIFO(opened.st_mode)
            or opened.st_uid != os.geteuid()
            or stat.S_IMODE(opened.st_mode) != 0o600
            or opened.st_nlink != 1
            or (opened.st_dev, opened.st_ino) != (initial.st_dev, initial.st_ino)
        ):
            raise RuntimeError("密码 FIFO 身份验证失败")
        identity = (opened.st_dev, opened.st_ino)
        view = memoryview(payload)
        while view:
            view = view[os.write(descriptor, view):]
        env = os.environ.copy()
        env.update({
            "SSH_ASKPASS": helper,
            "SSH_ASKPASS_REQUIRE": "force",
            "DISPLAY": env.get("DISPLAY") or "ztp-backup:0",
            "ZTP_BACKUP_PASSWORD_FIFO": str(fifo),
            "ZTP_BACKUP_FIFO_DEV": str(opened.st_dev),
            "ZTP_BACKUP_FIFO_INO": str(opened.st_ino),
        })
        env.pop("ZTP_BACKUP_PASSWORD", None)
        yield env
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        if fifo is not None:
            try:
                current = os.lstat(fifo)
            except FileNotFoundError:
                current = None
            if current is not None and (
                (current.st_dev, current.st_ino) == identity
                and stat.S_ISFIFO(current.st_mode)
                and current.st_nlink == 1
                and current.st_uid == os.geteuid()
                and stat.S_IMODE(current.st_mode) == 0o600
            ):
                os.unlink(fifo)


_KEY_AUTH_OPTS = [
    "-o", "BatchMode=yes", "-o", "PasswordAuthentication=no",
    "-o", "KbdInteractiveAuthentication=no",
    "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
]
_PASSWORD_AUTH_BASE_OPTS = [
    "-o", "BatchMode=no", "-o", "PubkeyAuthentication=no",
    "-o", "PasswordAuthentication=yes",
    "-o", "PreferredAuthentications=password,keyboard-interactive",
    "-o", "KbdInteractiveAuthentication=yes",
    "-o", "NumberOfPasswordPrompts=1",
]


def _pin_name(scope, target):
    identity = json.dumps(
        {"scope": scope, "target": target},
        ensure_ascii=True, sort_keys=True, separators=(",", ":"),
    ).encode("ascii")
    return hashlib.sha256(identity).hexdigest() + ".known_hosts"


def _validate_known_hosts_directory(path):
    parent_meta = os.lstat(Path(path).parent)
    try:
        metadata = os.lstat(path)
    except FileNotFoundError:
        try:
            os.mkdir(path, 0o700)
            if os.geteuid() == 0 and parent_meta.st_uid != 0:
                kfd = os.open(
                    path,
                    os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
                )
                try:
                    _maybe_fchown_as_root(kfd, parent_meta.st_uid, parent_meta.st_gid)
                    os.fchmod(kfd, 0o700)
                finally:
                    os.close(kfd)
            else:
                os.chmod(path, 0o700)
        except FileExistsError:
            pass
        metadata = os.lstat(path)
    expected_uid = parent_meta.st_uid if os.geteuid() == 0 else os.geteuid()
    if (
        not stat.S_ISDIR(metadata.st_mode)
        or metadata.st_uid != expected_uid
        or stat.S_IMODE(metadata.st_mode) != 0o700
        or Path(path).resolve(strict=True) != Path(path)
    ):
        raise ValueError(".ssh-known-hosts 必须是当前用户拥有的真实 0700 目录")
    return metadata


_SUPPORTED_HOST_KEY_TYPES = {
    "ssh-ed25519", "ssh-rsa",
    "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com",
}


def _read_pin_records(path, target, dir_fd=None):
    lookup = Path(path).name if dir_fd is not None else path
    try:
        if dir_fd is None:
            metadata = os.lstat(lookup)
        else:
            metadata = os.stat(lookup, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        return []
    expected_uid = (
        (os.fstat(dir_fd).st_uid if dir_fd is not None else os.lstat(Path(path).parent).st_uid)
        if os.geteuid() == 0
        else os.geteuid()
    )
    if (
        not stat.S_ISREG(metadata.st_mode)
        or metadata.st_nlink != 1
        or metadata.st_uid != expected_uid
        or stat.S_IMODE(metadata.st_mode) != 0o600
        or metadata.st_size > 64 * 1024
    ):
        raise ValueError("目标 SSH pin 必须是当前用户拥有的 single-link 0600 regular file")
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
    if dir_fd is None:
        descriptor = os.open(lookup, flags)
    else:
        descriptor = os.open(lookup, flags, dir_fd=dir_fd)
    try:
        opened = os.fstat(descriptor)
        if (opened.st_dev, opened.st_ino) != (metadata.st_dev, metadata.st_ino):
            raise ValueError("目标 SSH pin 在读取期间发生变化")
        payload = b""
        while len(payload) <= 64 * 1024:
            chunk = os.read(descriptor, min(8192, 64 * 1024 + 1 - len(payload)))
            if not chunk:
                break
            payload += chunk
    finally:
        os.close(descriptor)
    if len(payload) > 64 * 1024:
        raise ValueError("目标 SSH pin 超过 64 KiB")
    try:
        text = payload.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("目标 SSH pin 不是有效 UTF-8") from exc
    records = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        fields = stripped.split()
        if (
            len(fields) < 3
            or target not in fields[0].split(",")
            or fields[1] not in _SUPPORTED_HOST_KEY_TYPES
        ):
            raise ValueError("目标 SSH pin 含不可解析或其他目标记录")
        _record_fingerprint(stripped)
        records.append(stripped)
    if not records:
        raise ValueError("目标 SSH pin 没有目标记录")
    return records


def _known_hosts_authority(project_output, scope, target):
    project = Path(project_output).resolve(strict=True)
    if not project.is_dir():
        raise ValueError("backup project output 不是真实目录")
    directory = project / ".ssh-known-hosts"
    _validate_known_hosts_directory(directory)
    pin = directory / _pin_name(scope, target)
    records = _read_pin_records(pin, target)
    return pin, records


@contextmanager
def _held_known_hosts_authority(project_output, scope, target):
    project = Path(project_output).resolve(strict=True)
    if not project.is_dir():
        raise ValueError("backup project output 不是真实目录")
    directory = project / ".ssh-known-hosts"
    metadata = _validate_known_hosts_directory(directory)
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_DIRECTORY
    descriptor = os.open(directory, flags)
    try:
        opened = os.fstat(descriptor)
        identity = (opened.st_dev, opened.st_ino)
        expected_uid = metadata.st_uid if os.geteuid() == 0 else os.geteuid()
        if (
            identity != (metadata.st_dev, metadata.st_ino)
            or not stat.S_ISDIR(opened.st_mode)
            or opened.st_uid != expected_uid
            or stat.S_IMODE(opened.st_mode) != 0o700
        ):
            raise ValueError(".ssh-known-hosts 在打开期间发生变化")
        name = _pin_name(scope, target)
        yield {
            "directory": directory,
            "directory_fd": descriptor,
            "directory_identity": identity,
            "pin": directory / name,
            "pin_name": name,
            "records": _read_pin_records(name, target, dir_fd=descriptor),
            "created_identity": None,
        }
    finally:
        os.close(descriptor)


def _validate_held_authority_parent(authority):
    metadata = _validate_known_hosts_directory(authority["directory"])
    if (metadata.st_dev, metadata.st_ino) != authority["directory_identity"]:
        raise ValueError(".ssh-known-hosts project-scoped authority 身份发生变化")
    opened = os.fstat(authority["directory_fd"])
    if (opened.st_dev, opened.st_ino) != authority["directory_identity"]:
        raise ValueError("held .ssh-known-hosts directory 身份发生变化")


def _persist_first_use_pin(directory_fd, name, record, target):
    # Validate the independent keyscan record before making any authority file.
    if len(record.splitlines()) != 1:
        raise ValueError("首次 SSH pin 必须是单一 public-key record")
    fields = record.split()
    if len(fields) < 3 or target not in fields[0].split(","):
        raise ValueError("首次 SSH pin 目标不匹配")
    _record_fingerprint(record)
    payload = (record + "\n").encode("utf-8")
    flags = (
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW
    )
    try:
        descriptor = os.open(name, flags, 0o600, dir_fd=directory_fd)
    except FileExistsError:
        existing = _read_pin_records(name, target, dir_fd=directory_fd)
        if existing != [record]:
            raise ValueError("并发创建的 SSH pin 与扫描结果不一致")
        return None
    created_identity = None
    dir_meta = os.fstat(directory_fd)
    expected_uid = dir_meta.st_uid if os.geteuid() == 0 else os.geteuid()
    try:
        _maybe_fchown_as_root(descriptor, dir_meta.st_uid, dir_meta.st_gid)
        os.fchmod(descriptor, 0o600)
        metadata = os.fstat(descriptor)
        created_identity = (metadata.st_dev, metadata.st_ino)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_nlink != 1
            or metadata.st_uid != expected_uid
            or stat.S_IMODE(metadata.st_mode) != 0o600
        ):
            raise ValueError("新 SSH pin 身份不安全")
        view = memoryview(payload)
        while view:
            view = view[os.write(descriptor, view):]
        os.fsync(descriptor)
    except BaseException:
        try:
            current = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
            if created_identity == (current.st_dev, current.st_ino):
                os.unlink(name, dir_fd=directory_fd)
                os.fsync(directory_fd)
        except OSError:
            pass
        raise
    finally:
        os.close(descriptor)
    os.fsync(directory_fd)
    return created_identity


def _remove_created_pin(authority):
    identity = authority.get("created_identity")
    if identity is None:
        return
    try:
        metadata = os.stat(
            authority["pin_name"], dir_fd=authority["directory_fd"],
            follow_symlinks=False,
        )
        if (
            (metadata.st_dev, metadata.st_ino) == identity
            and stat.S_ISREG(metadata.st_mode)
            and metadata.st_nlink == 1
        ):
            os.unlink(authority["pin_name"], dir_fd=authority["directory_fd"])
            os.fsync(authority["directory_fd"])
    except OSError:
        pass


def _record_fingerprint(record):
    fields = record.split()
    if len(fields) < 3:
        raise ValueError("SSH public-key record 不完整")
    try:
        raw = base64.b64decode(fields[2].encode("ascii"), validate=True)
    except (UnicodeEncodeError, ValueError) as exc:
        raise ValueError("SSH public-key record base64 无效") from exc
    offset = 0

    def read_ssh_string(label, maximum=64 * 1024):
        nonlocal offset
        if offset + 4 > len(raw):
            raise ValueError(f"SSH public-key {label} length 缺失")
        size = int.from_bytes(raw[offset:offset + 4], "big")
        offset += 4
        if size > maximum or offset + size > len(raw):
            raise ValueError(f"SSH public-key {label} length 无效")
        value = raw[offset:offset + size]
        offset += size
        return value

    algorithm_bytes = read_ssh_string("algorithm", 128)
    try:
        wire_algorithm = algorithm_bytes.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ValueError("SSH public-key wire algorithm 不是 ASCII") from exc
    if (
        fields[1] not in _SUPPORTED_HOST_KEY_TYPES
        or wire_algorithm != fields[1]
    ):
        raise ValueError("SSH public-key label 与 wire algorithm 不一致")

    def require_mpint(label):
        value = read_ssh_string(label)
        if not value or value[0] & 0x80 or all(byte == 0 for byte in value):
            raise ValueError(f"SSH RSA {label} mpint 无效")
        if len(value) > 1 and value[0] == 0 and not value[1] & 0x80:
            raise ValueError(f"SSH RSA {label} mpint 非规范")

    if wire_algorithm == "ssh-ed25519":
        if len(read_ssh_string("ed25519 key", 32)) != 32:
            raise ValueError("SSH ed25519 key 必须精确为 32 bytes")
    elif wire_algorithm == "ssh-rsa":
        require_mpint("exponent")
        require_mpint("modulus")
    elif wire_algorithm.startswith("ecdsa-sha2-"):
        curve = wire_algorithm.removeprefix("ecdsa-sha2-").encode("ascii")
        if read_ssh_string("ECDSA curve", 32) != curve:
            raise ValueError("SSH ECDSA curve 与 algorithm 不一致")
        point_sizes = {b"nistp256": 65, b"nistp384": 97, b"nistp521": 133}
        point = read_ssh_string("ECDSA point", 133)
        if len(point) != point_sizes.get(curve) or not point.startswith(b"\x04"):
            raise ValueError("SSH ECDSA public point 无效")
    elif wire_algorithm == "sk-ssh-ed25519@openssh.com":
        if len(read_ssh_string("SK ed25519 key", 32)) != 32:
            raise ValueError("SSH SK ed25519 key 必须精确为 32 bytes")
        if not read_ssh_string("SK application"):
            raise ValueError("SSH SK application 不能为空")
    elif wire_algorithm == "sk-ecdsa-sha2-nistp256@openssh.com":
        if read_ssh_string("SK ECDSA curve", 32) != b"nistp256":
            raise ValueError("SSH SK ECDSA curve 无效")
        point = read_ssh_string("SK ECDSA point", 65)
        if len(point) != 65 or not point.startswith(b"\x04"):
            raise ValueError("SSH SK ECDSA public point 无效")
        if not read_ssh_string("SK application"):
            raise ValueError("SSH SK application 不能为空")
    if offset != len(raw):
        raise ValueError("SSH public-key wire record 含 trailing bytes")
    digest = base64.b64encode(hashlib.sha256(raw).digest()).decode("ascii")
    return "SHA256:" + digest.rstrip("=")


def _keyscan_type(host_key_type):
    if host_key_type == "ssh-ed25519":
        return "ed25519"
    if host_key_type == "ssh-rsa":
        return "rsa"
    if host_key_type.startswith("ecdsa-sha2-"):
        return "ecdsa"
    if host_key_type == "sk-ssh-ed25519@openssh.com":
        return "ed25519-sk"
    if host_key_type == "sk-ecdsa-sha2-nistp256@openssh.com":
        return "ecdsa-sk"
    raise ValueError("现有 SSH pin 使用不支持的 public-key 算法")


def _scan_offered_host_key(target, timeout, secret=None, key_type=None):
    scan_timeout = max(1, min(10, int(timeout)))
    requested_type = _keyscan_type(key_type) if key_type else "ed25519,ecdsa,rsa"
    environment = {
        key: value for key, value in os.environ.items()
        if key not in {
            "SSH_ASKPASS", "SSH_ASKPASS_REQUIRE", "ZTP_BACKUP_PASSWORD",
            "ZTP_BACKUP_PASSWORD_FIFO", "ZTP_BACKUP_FIFO_DEV",
            "ZTP_BACKUP_FIFO_INO",
        } and (not secret or secret not in value)
    }
    completed = _run_bounded_process(
        [
            _ssh_keyscan_binary(environment), "-T", str(scan_timeout), "-t",
            requested_type, target,
        ],
        scan_timeout, env=environment,
    )
    if completed.returncode != 0:
        has_key_data = any(
            line.strip() and not line.lstrip().startswith("#")
            for line in completed.stdout.splitlines()
        )
        if completed.returncode in (1, 124) and not has_key_data:
            diagnostic = _safe_ssh_diagnostic(completed.stderr, secret)
            detail = f"ssh-keyscan exit={completed.returncode}"
            if diagnostic:
                detail += f": {diagnostic}"
            raise _HostKeyScanUnavailable(f"无法取得对端 SSH public key: {detail}")
        raise RuntimeError(
            f"无法取得对端 SSH public key: ssh-keyscan exit={completed.returncode}"
        )
    records = [
        line.strip() for line in completed.stdout.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    valid = []
    for record in records:
        fields = record.split()
        if (
            len(fields) < 3
            or target not in fields[0].split(",")
            or fields[1] not in _SUPPORTED_HOST_KEY_TYPES
            or (key_type is not None and fields[1] != key_type)
        ):
            continue
        try:
            _record_fingerprint(record)
        except ValueError:
            continue
        valid.append(record)
    distinct = list(dict.fromkeys(valid))
    if not distinct:
        raise ValueError("对端没有返回目标的有效 SSH public key")
    if len(distinct) != 1:
        raise ValueError("对端返回冲突的 SSH public key")
    return distinct[0]


def _known_hosts_command_options(record):
    fields = record.split()
    if len(fields) < 3:
        raise ValueError("KnownHostsCommand record 不完整")
    helper = _trusted_known_hosts_command_helper()
    command = f"{helper} '%%s\\n' {shlex.quote(record)}"
    return [
        "-o", "StrictHostKeyChecking=yes",
        "-o", "UserKnownHostsFile=/dev/null",
        "-o", "GlobalKnownHostsFile=/dev/null",
        "-o", f"KnownHostsCommand={command}",
        "-o", f"HostKeyAlgorithms={fields[1]}",
        "-o", "CheckHostIP=no",
        "-o", "UpdateHostKeys=no",
    ]


def _changed_key_error(target, authority, pinned_records, timeout, password):
    if not pinned_records:
        raise RuntimeError("changed-key refusal 缺少现有 pin")
    _validate_held_authority_parent(authority)
    before_records = _read_pin_records(
        authority["pin_name"], target, dir_fd=authority["directory_fd"],
    )
    if before_records != pinned_records:
        raise ValueError("changed-key pin 在证据采集前发生变化")
    pinned_key_type = pinned_records[0].split()[1]
    offered = _scan_offered_host_key(
        target, timeout, password, key_type=pinned_key_type,
    )
    _validate_held_authority_parent(authority)
    after_records = _read_pin_records(
        authority["pin_name"], target, dir_fd=authority["directory_fd"],
    )
    if after_records != pinned_records:
        raise ValueError("changed-key pin 在证据采集期间发生变化")
    pinned_fingerprint = _record_fingerprint(pinned_records[0])
    offered_fingerprint = _record_fingerprint(offered)
    return (
        f"SSH host key changed for target={target}\n"
        f"pinned_fingerprint={pinned_fingerprint}\n"
        f"offered_fingerprint={offered_fingerprint}\n"
        f"rm -- {shlex.quote(str(authority['pin']))}"
    )


def _is_changed_key_error(stderr):
    lowered = (stderr or "").casefold()
    return (
        "remote host identification has changed" in lowered
        or "host key verification failed" in lowered
    )


_SSH_TRANSPORT_ERROR_MARKERS = (
    "connection refused",
    "connection timed out",
    "operation timed out",
    "no route to host",
    "network is unreachable",
    "could not resolve hostname",
    "name or service not known",
    "temporary failure in name resolution",
    "connection reset",
    "kex_exchange_identification",
    "broken pipe",
)

_SSH_AUTH_REJECTION_MARKERS = (
    "permission denied",
    "authentication failed",
    "authentication failure",
    "publickey",
    "keyboard-interactive",
    "too many authentication failures",
    "access denied",
    "invalid password",
    "incorrect password",
)

_SUDO_AUTH_REJECTION_MARKERS = (
    "sorry, try again",
    "incorrect password",
    "authentication failure",
    "authentication failed",
    "wrong password",
    "bad password",
    "pam_authenticate",
)


def _is_ssh_auth_rejection(stderr_text, returncode):
    if isinstance(returncode, bool) or returncode in (0, 124, 125):
        return False
    lowered = (stderr_text or "").casefold()
    if not lowered or _is_changed_key_error(lowered):
        return False
    if "permission denied" not in lowered and any(
        marker in lowered for marker in _SSH_TRANSPORT_ERROR_MARKERS
    ):
        return False
    return any(marker in lowered for marker in _SSH_AUTH_REJECTION_MARKERS)


def _is_sudo_auth_rejection(yaml_rc, yaml_err):
    if isinstance(yaml_rc, bool) or yaml_rc in (0, 124, 125, 126):
        return False
    lowered = (yaml_err or "").casefold()
    return any(marker in lowered for marker in _SUDO_AUTH_REJECTION_MARKERS)


def _password_ssh_attempt(
    user, password, target, command, timeout, project_output, scope,
    stdin_text=None,
):
    if not isinstance(password, str) or password == "":
        raise ValueError("credentials_required_after_restart: empty password login probe is forbidden")
    # Trust/capability checks intentionally precede keyscan and password setup.
    _trusted_known_hosts_command_helper()
    _require_known_hosts_command_support()
    with _held_known_hosts_authority(
        project_output, scope, target,
    ) as authority:
        records = authority["records"]
        if not records:
            try:
                offered = _scan_offered_host_key(
                    target, timeout, password, key_type="ssh-ed25519",
                )
            except _HostKeyScanUnavailable as exc:
                raise _FirstUseHostKeyUnavailable(str(exc)) from exc
            authority["created_identity"] = _persist_first_use_pin(
                authority["directory_fd"], authority["pin_name"],
                offered, target,
            )
            records = _read_pin_records(
                authority["pin_name"], target,
                dir_fd=authority["directory_fd"],
            )
            authority["records"] = records
        if not records:
            raise ValueError("password SSH 缺少持久 host-key pin")
        options = _PASSWORD_AUTH_BASE_OPTS + _known_hosts_command_options(records[0])
        input_options = {} if stdin_text is None else {"stdin_text": stdin_text}
        with _password_ssh_env(password) as password_env:
            result = _run_ssh(
                user, target, command, timeout, options,
                env=password_env, **input_options,
            )
        try:
            _validate_held_authority_parent(authority)
            current_records = _read_pin_records(
                authority["pin_name"], target,
                dir_fd=authority["directory_fd"],
            )
            if current_records != records:
                raise ValueError("SSH pin 在 password operation 期间发生变化")
        except BaseException:
            _remove_created_pin(authority)
            raise
        safe_error = None
        if result.returncode != 0 and _is_changed_key_error(result.stderr):
            safe_error = _changed_key_error(
                target, authority, records, timeout, password,
            )
        return result, safe_error, authority["pin"]


def _ssh(
    user, password, ip, cmd, timeout=30, stdin_text=None, project_output=None,
    scope=None, max_output_bytes=None, *, strict_utf8=False,
):
    """
    先用无副作用的 ``true`` 确定认证方式，再执行远端命令。

    远端命令自身退出非零（例如 sudo 密码错误）不能被当成 SSH 公钥认证
    失败，否则脚本会错误切换到密码登录，并用 ``Permission denied`` 掩盖
    原始命令错误。
    """
    selected_scope = scope or _ENVIRONMENT
    project_identity = (
        str(Path(project_output).resolve(strict=True))
        if project_output is not None else ""
    )
    key = (project_identity, selected_scope, user, ip)
    with _AUTH_LOCK:
        mode = _AUTH_MODES.get(key)

    slot = getattr(_SSH_TLS, "platform_slot", None)
    pin = None
    if mode is None:
        probe = _run_ssh(user, ip, "true", timeout, _KEY_AUTH_OPTS)
        if probe.returncode == 0:
            mode = "key"
        elif password:
            if project_output is None:
                raise ValueError("密码 SSH 需要 project-scoped known-host authority")
            halt = get_platform_auth_halt(slot, password) if slot else None
            if halt is not None:
                return (
                    "",
                    f"auth_halted ({slot}): cancelled password login after {halt[0]}",
                    255,
                )

            def _do_pw_probe():
                try:
                    return _password_ssh_attempt(
                        user, password, ip, "true", timeout,
                        project_output, selected_scope,
                    )
                except _FirstUseHostKeyUnavailable as exc:
                    diagnostic = _safe_ssh_diagnostic(probe.stderr, password)
                    if diagnostic:
                        raise _FirstUseHostKeyUnavailable(
                            f"{exc}; prior key-auth probe: {diagnostic}"
                        ) from exc
                    raise

            if slot in _PLATFORM_FIRST_PW_LOCKS and not is_platform_password_verified(slot):
                with _PLATFORM_FIRST_PW_LOCKS[slot]:
                    halt = get_platform_auth_halt(slot, password)
                    if halt is not None:
                        return (
                            "",
                            f"auth_halted ({slot}): cancelled password login after {halt[0]}",
                            255,
                        )
                    probe, safe_error, pin = _do_pw_probe()
                    if probe.returncode == 0:
                        mark_platform_password_verified(slot, password=password)
                    elif safe_error is None and _is_ssh_auth_rejection(probe.stderr, probe.returncode):
                        diag = _safe_ssh_diagnostic(probe.stderr, password) or "Permission denied"
                        trip_platform_auth_halt(slot, "auth_failed", diag, password=password)
                        return probe.stdout, f"auth_failed ({slot}): {diag}", probe.returncode
            else:
                probe, safe_error, pin = _do_pw_probe()
                if probe.returncode == 0:
                    mark_platform_password_verified(slot, password=password)
                elif safe_error is None and _is_ssh_auth_rejection(probe.stderr, probe.returncode):
                    diag = _safe_ssh_diagnostic(probe.stderr, password) or "Permission denied"
                    if slot:
                        trip_platform_auth_halt(slot, "auth_failed", diag, password=password)
                        return probe.stdout, f"auth_failed ({slot}): {diag}", probe.returncode
            if probe.returncode == 0:
                mode = "password"
            else:
                if safe_error is not None:
                    return probe.stdout, safe_error, probe.returncode
                return probe.stdout, probe.stderr.strip(), probe.returncode
        else:
            if _is_ssh_auth_rejection(probe.stderr, probe.returncode):
                slot_tag = slot or "ssh"
                return (
                    probe.stdout,
                    f"credentials_required_after_restart ({slot_tag}): SSH publickey authentication rejected and no RAM password configured",
                    probe.returncode,
                )
            return probe.stdout, probe.stderr.strip(), probe.returncode

        with _AUTH_LOCK:
            _AUTH_MODES[key] = (mode, pin)
    else:
        mode, pin = mode

    input_options = (
        {} if stdin_text is None else {"stdin_text": stdin_text}
    )
    prev_limit = getattr(_SSH_TLS, "max_output_bytes", None)
    _SSH_TLS.max_output_bytes = max_output_bytes
    try:
        if mode == "key":
            result = _run_ssh(
                user, ip, cmd, timeout, _KEY_AUTH_OPTS, **input_options,
            )
        else:
            if slot:
                halt = get_platform_auth_halt(slot, password)
                if halt is not None:
                    return (
                        "",
                        f"auth_halted ({slot}): cancelled password command after {halt[0]}",
                        255,
                    )
            result, safe_error, pin = _password_ssh_attempt(
                user, password, ip, cmd, timeout,
                project_output, selected_scope, stdin_text=stdin_text,
            )
            if safe_error is not None:
                return result.stdout, safe_error, result.returncode
            if result.returncode != 0 and _is_ssh_auth_rejection(result.stderr, result.returncode):
                diag = _safe_ssh_diagnostic(result.stderr, password) or "Permission denied"
                if slot:
                    trip_platform_auth_halt(slot, "auth_failed", diag, password=password)
                    return result.stdout, f"auth_failed ({slot}): {diag}", result.returncode
    finally:
        _SSH_TLS.max_output_bytes = prev_limit
    if strict_utf8 and result.returncode == 0 and getattr(result, "stdout_utf8_valid", True) is False:
        raw_len = getattr(result, "raw_stdout_bytes_len", len(result.stdout.encode("utf-8")))
        return (
            "",
            f"远端返回非法 UTF-8 字节（原始长度 {raw_len} 字节），拒绝写入损坏备份",
            126,
        )
    return result.stdout, result.stderr.strip(), result.returncode


_SUDO_NON_RECOVERABLE_MARKERS = (
    "not in the sudoers",
    "sudoers",
    "is not allowed",
    "not allowed",
    "not allowed to execute",
    "authentication failure",
    "authentication failed",
    "sorry, try again",
    "incorrect password",
    "account",
    "expired",
    "locked",
    "pam_",
    "plugin",
    "permission denied",
    "no such file",
    "exceed",
    "unknown user",
    "unable to resolve",
)


def _sudo_nopass_can_retry_with_password(yaml_rc: int, yaml_err: str) -> bool:
    if isinstance(yaml_rc, bool) or yaml_rc != 1:
        return False
    err_low = (yaml_err or "").lower()
    if any(marker in err_low for marker in _SUDO_NON_RECOVERABLE_MARKERS):
        return False
    return (
        "a password is required" in err_low
        or "a terminal is required" in err_low
        or "[sudo] password" in err_low
        or err_low.strip() == "password:"
    )


def _sudo_stderr_needs_password(stderr_text: str) -> bool:
    return _sudo_nopass_can_retry_with_password(1, stderr_text)


def _compact_error(message, limit=180):
    """把 SSH/sudo 多行错误压缩成适合单行设备汇总的文本。"""
    text = " ".join((message or "").split())
    if len(text) > limit:
        return text[: limit - 3] + "..."
    return text


def _safe_ssh_diagnostic(message, secret, limit=120):
    """Keep untrusted SSH stderr bounded, single-line, and free of the password."""
    value = message or ""
    if secret:
        value = value.replace(secret, "[REDACTED]")
    printable = "".join(
        character for character in value
        if character.isprintable() or character.isspace()
    )
    if secret:
        printable = printable.replace(secret, "[REDACTED]")
    return _compact_error(printable, limit=limit)


def _parse_mgmt_default_gateway_route_output(route_out: str, iface: str) -> str:
    candidate_lines = []
    for line in (route_out or "").splitlines():
        dev_match = re.search(r"\bdev\s+(\S+)", line)
        if dev_match and dev_match.group(1) != iface:
            continue
        candidate_lines.append(line)
    via_match = re.search(r"\bvia\s+(\S+)", "\n".join(candidate_lines))
    if not via_match:
        return ""
    try:
        return str(ipaddress.IPv4Address(via_match.group(1)))
    except ValueError:
        return ""


def _read_mgmt_default_gateway(_read_fn, iface: str) -> str:
    """Read management interface default IPv4 gateway across VRF and non-VRF OSes."""
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,32}", iface):
        return ""
    link_line = _read_fn(f"ip -o link show dev {iface} 2>/dev/null") or ""
    vrf_match = re.search(r"\bmaster\s+([A-Za-z0-9_.-]{1,32})\b", link_line)
    if vrf_match:
        vrf = vrf_match.group(1)
        route_out = (
            _read_fn(
                f"ip route show vrf {shlex.quote(vrf)} default dev {iface} 2>/dev/null"
            )
            or ""
        )
    else:
        route_out = _read_fn(f"ip route show default dev {iface} 2>/dev/null") or ""
    return _parse_mgmt_default_gateway_route_output(route_out, iface)


_BATCH_NET_META_CMD = (
    "printf '__HTTP_NET_META_BEGIN__\\n'; "
    "printf 'ETH1_MAC=%s\\n' \"$(cat /sys/class/net/eth1/address 2>/dev/null)\"; "
    "ip -4 addr show eth0 2>/dev/null | awk '/inet / {print \"ETH0_CIDR=\" $2; exit}'; "
    "l0=$(ip -o link show dev eth0 2>/dev/null | head -n 1); "
    "printf 'ETH0_LINK=%s\\n' \"$l0\"; "
    "v0=$(printf '%s\\n' \"$l0\" | awk '{for(i=1;i<=NF;i++) if($i==\"master\"){print $(i+1); exit}}'); "
    "printf '__ETH0_ROUTE_BEGIN__\\n'; "
    "if [ -n \"$v0\" ] && printf '%s' \"$v0\" | grep -Eq '^[A-Za-z0-9_.-]{1,32}$'; then "
    "ip route show vrf \"$v0\" default dev eth0 2>/dev/null; "
    "else ip route show default dev eth0 2>/dev/null; fi; "
    "printf '__ETH0_ROUTE_END__\\n'; "
    "ip -4 addr show eth1 2>/dev/null | awk '/inet / {print \"ETH1_CIDR=\" $2; exit}'; "
    "l1=$(ip -o link show dev eth1 2>/dev/null | head -n 1); "
    "printf 'ETH1_LINK=%s\\n' \"$l1\"; "
    "v1=$(printf '%s\\n' \"$l1\" | awk '{for(i=1;i<=NF;i++) if($i==\"master\"){print $(i+1); exit}}'); "
    "printf '__ETH1_ROUTE_BEGIN__\\n'; "
    "if [ -n \"$v1\" ] && printf '%s' \"$v1\" | grep -Eq '^[A-Za-z0-9_.-]{1,32}$'; then "
    "ip route show vrf \"$v1\" default dev eth1 2>/dev/null; "
    "else ip route show default dev eth1 2>/dev/null; fi; "
    "printf '__ETH1_ROUTE_END__\\n'; "
    "printf '__HTTP_NET_META_END__\\n'"
)


def _parse_batched_net_meta(text: str):
    if "__HTTP_NET_META_BEGIN__" not in text or "__HTTP_NET_META_END__" not in text:
        return None
    body = text.split("__HTTP_NET_META_BEGIN__", 1)[1].split("__HTTP_NET_META_END__", 1)[0]
    eth1_mac = ""
    eth0_cidr = ""
    eth1_cidr = ""
    eth0_route_lines = []
    eth1_route_lines = []
    route_mode = ""
    for line in body.splitlines():
        if line == "__ETH0_ROUTE_BEGIN__":
            route_mode = "eth0"
            continue
        if line == "__ETH0_ROUTE_END__":
            route_mode = ""
            continue
        if line == "__ETH1_ROUTE_BEGIN__":
            route_mode = "eth1"
            continue
        if line == "__ETH1_ROUTE_END__":
            route_mode = ""
            continue
        if route_mode == "eth0":
            eth0_route_lines.append(line)
            continue
        if route_mode == "eth1":
            eth1_route_lines.append(line)
            continue
        if line.startswith("ETH1_MAC="):
            eth1_mac = line.split("=", 1)[1].strip()
        elif line.startswith("ETH0_CIDR="):
            eth0_cidr = line.split("=", 1)[1].strip()
        elif line.startswith("ETH1_CIDR="):
            eth1_cidr = line.split("=", 1)[1].strip()
    e0_ip, _, e0_pfx = eth0_cidr.partition("/") if "/" in eth0_cidr else (eth0_cidr, "", "")
    e1_ip, _, e1_pfx = eth1_cidr.partition("/") if "/" in eth1_cidr else (eth1_cidr, "", "")
    return {
        "eth1_mac": eth1_mac,
        "eth0_ip": e0_ip.strip(),
        "eth0_pfx": e0_pfx.strip(),
        "eth0_gw": _parse_mgmt_default_gateway_route_output("\n".join(eth0_route_lines), "eth0"),
        "eth1_ip": e1_ip.strip(),
        "eth1_pfx": e1_pfx.strip(),
        "eth1_gw": _parse_mgmt_default_gateway_route_output("\n".join(eth1_route_lines), "eth1"),
    }

# ── 单台设备收集 ──────────────────────────────────────────────────────────────

def _has_device_identity_changed_since_start(dev, fallback_csv_paths=None):
    """Re-verify `(sn, eth0_mac, eth1_mac)` in readable CSV / effective inventory before publishing backup."""
    src_csv = getattr(dev, "_source_csv_path", None)
    if not src_csv and fallback_csv_paths:
        for cand in fallback_csv_paths:
            if cand and os.path.isfile(cand):
                src_csv = os.fspath(cand)
                break
    if not src_csv or not os.path.isfile(src_csv):
        return False

    hn_key = str(dev.get("hostname") or "").strip().casefold()
    if not hn_key:
        return False
    is_air = str(dev.get("fmt") or "").strip().casefold() == "air"
    init_eff = getattr(dev, "_initial_effective_id", None)
    if init_eff is None:
        init_eff = _canonical_identity_tuple(dev.get("sn"), dev.get("eth0_mac"), dev.get("eth1_mac"))

    try:
        latest_rows = load_devices_csv(src_csv)
    except (OSError, ValueError, csv.Error, RuntimeError, StopIteration):
        latest_rows = None

    if latest_rows is not None:
        matched = None
        for r in latest_rows:
            r_air = str(r.get("fmt") or "").strip().casefold() == "air"
            if r_air == is_air and str(r.get("hostname") or "").strip().casefold() == hn_key:
                matched = r
                break
        if matched is None:
            # Dynamic AIR devices synthesized from DHCP leases are absent from CSV at start too;
            # only treat absence as drift when `_source_csv_path` was bound by `load_devices_csv`.
            if getattr(dev, "_source_csv_path", None):
                return True
        else:
            cur_eff = _canonical_identity_tuple(matched.get("sn"), matched.get("eth0_mac"), matched.get("eth1_mac"))
            if cur_eff != init_eff:
                return True

    init_raw = getattr(dev, "_initial_raw_id", None)
    if init_raw is not None:
        cur_raw_map = _snapshot_raw_csv_identities(src_csv)
        if cur_raw_map is not None:
            cur_raw = cur_raw_map.get((is_air, hn_key))
            if cur_raw != init_raw:
                return True

    return False


def collect_device(dev, out_dir, eth_pass, ib_pass, nvl_pass, spx_pass=""):
    slot = _platform_password_slot(dev.get("fmt", "eth"))
    prev_slot = getattr(_SSH_TLS, "platform_slot", None)
    _SSH_TLS.platform_slot = slot
    try:
        cumulus_pass = spx_pass if slot == "spx" else eth_pass
        return _collect_device_impl(dev, out_dir, cumulus_pass, ib_pass, nvl_pass, slot)
    finally:
        _SSH_TLS.platform_slot = prev_slot


def _collect_device_impl(dev, out_dir, eth_pass, ib_pass, nvl_pass, slot):
    hostname = dev["hostname"]
    fmt      = dev["fmt"]
    if fmt == "ib":
        user, password, yaml_remote = DEFAULT_IB_USER,  ib_pass,  IB_YAML_PATH
    elif fmt == "nvl":
        user, password, yaml_remote = DEFAULT_NVL_USER, nvl_pass, NVL_YAML_PATH
    else:
        user, password, yaml_remote = DEFAULT_ETH_USER, eth_pass, ETH_YAML_PATH
    output_type = _backup_category(fmt)
    sub_dir = os.path.join(out_dir, output_type)
    project_output = Path(out_dir).resolve(strict=True).parent

    log    = [f"######## Collect info of {hostname}"]
    result = None

    if password:
        pre_halt = get_platform_auth_halt(slot, password)
        if pre_halt is not None:
            log.append(
                f"[ERROR] auth_halted ({slot}): cancelled authentication attempt after {pre_halt[0]}"
            )
            log.append(f"######## End of info collection for {hostname}")
            return log, result

    # IP is transport only.  Prefer inventory IPs; hostname DNS may resolve to
    # the wrong environment when Production and AIR reuse addressing.
    connect_target = None
    transition_ips = set(dev.get("transition_ssh_ips") or [])
    candidates = [
        (address, "eth0 dynamic lease (transition)")
        for address in transition_ips
    ]
    candidates.append((dev["eth0_ip"], "eth0_ip"))
    candidates.extend(
        (address, "same-subnet SVI")
        for address in dev.get("alternate_ssh_ips", ())
        if address not in transition_ips
    )
    candidates.extend([
        (dev["eth1_ip"], "eth1_ip"),
        (hostname, "hostname"),
    ])
    expected_hostname = hostname.strip().split(".", 1)[0]
    try:
        ipaddress.ip_address(str(dev.get("eth0_ip") or "").strip())
        has_valid_eth0_ip = True
    except ValueError:
        has_valid_eth0_ip = False
    tried_ips: set[str] = set()
    eth0_ip_failed = False

    for target, label in candidates:
        if not target:
            continue
        if label == "hostname" and has_valid_eth0_ip and eth0_ip_failed:
            if target in tried_ips:
                log.append(f"Not able to use {target} ({label}): 地址已尝试且不可达，跳过")
                continue
            try:
                addr_infos = socket.getaddrinfo(target, 22, type=socket.SOCK_STREAM)
            except OSError as exc:
                log.append(
                    f"Not able to use {target} ({label}): {_compact_error(str(exc)) or 'hostname 无法解析'}"
                )
                continue
            resolved_ips = {
                str(info[4][0]) for info in addr_infos
                if len(info) >= 5 and info[4]
            }
            if not resolved_ips:
                log.append(f"Not able to use {target} ({label}): hostname 未解析出可达地址")
                continue
            if resolved_ips <= tried_ips:
                log.append(
                    f"Not able to use {target} ({label}): 解析地址 {', '.join(sorted(resolved_ips))} 已尝试且不可达，跳过"
                )
                continue
        try:
            ipaddress.ip_address(target)
            target_is_ip = True
        except ValueError:
            target_is_ip = False
        try:
            actual_hostname, actual_err, actual_rc = _ssh(
                user, password, target, "hostname -s 2>/dev/null",
                project_output=project_output, scope=_ENVIRONMENT,
            )
        except _FirstUseHostKeyUnavailable as exc:
            if target_is_ip:
                tried_ips.add(target)
            if label == "eth0_ip":
                eth0_ip_failed = True
            log.append(
                f"Not able to use {target} ({label}): {_compact_error(str(exc))}"
            )
            continue
        actual_hostname = actual_hostname.strip().split(".", 1)[0]
        if actual_rc != 0:
            if target_is_ip:
                tried_ips.add(target)
            if label == "eth0_ip":
                eth0_ip_failed = True
            detail = _compact_error(actual_err) or f"exit={actual_rc}"
            if (actual_err or "").startswith("SSH host key changed for target="):
                changed_lines = actual_err.splitlines()
                log.append("[ERROR] " + " ".join(changed_lines[:2]))
                log.extend(changed_lines[2:])
                return log, result
            if (actual_err or "").startswith((
                "auth_failed (",
                "auth_halted (",
                "credentials_required_after_restart (",
            )):
                log.append(f"[ERROR] {detail}")
                log.append(f"######## End of info collection for {hostname}")
                return log, result
            if _is_ssh_auth_rejection(actual_err, actual_rc):
                if not password:
                    req_msg = (
                        f"credentials_required_after_restart ({slot}): "
                        f"{detail or 'SSH publickey rejected and no RAM password configured'}"
                    )
                    log.append(f"[ERROR] {req_msg}")
                    log.append(f"######## End of info collection for {hostname}")
                    return log, result
                diag = _safe_ssh_diagnostic(actual_err, password) or "Permission denied"
                trip_platform_auth_halt(slot, "auth_failed", diag, password=password)
                fail_msg = f"auth_failed ({slot}): {diag}"
                log.append(f"[ERROR] {fail_msg}")
                log.append(f"######## End of info collection for {hostname}")
                return log, result
            log.append(f"Not able to use {target} ({label}): {detail}")
            continue
        transitional = target in transition_ips
        if (actual_hostname.lower() != expected_hostname.lower()
                and not dev.get("dynamic_dhcp") and not transitional):
            detail = actual_hostname or "hostname 为空"
            log.append(
                f"[ERROR] 设备身份不匹配：通过 {target} 期望 {expected_hostname}，"
                f"实际 {detail}；为防止 AIR/Production 数据串写，跳过"
            )
            log.append(f"######## End of info collection for {hostname}")
            return log, result
        if dev.get("dynamic_dhcp") or transitional:
            raw_expected_mac = str(dev.get("eth0_mac") or "").strip()
            expected_mac = normalize_mac(raw_expected_mac)
            if raw_expected_mac.casefold() not in device_identity.MAC_NA_WORDS and not expected_mac:
                log.append(
                    f"[ERROR] 动态地址身份配置无效：{hostname} 的 eth0 MAC {raw_expected_mac!r} 格式非法；跳过"
                )
                log.append(f"######## End of info collection for {hostname}")
                return log, result
            raw_expected_sn = str(dev.get("sn") or "").strip()
            if raw_expected_sn.casefold() in device_identity.SN_EMPTY_WORDS:
                expected_sn = ""
            else:
                expected_sn = _normalize_strict_observed_sn(raw_expected_sn)
                if not expected_sn:
                    log.append(
                        f"[ERROR] 动态地址身份配置无效：{hostname} 的硬件序列号 SN {raw_expected_sn!r} 格式非法；跳过"
                    )
                    log.append(f"######## End of info collection for {hostname}")
                    return log, result
            if not expected_mac and not expected_sn:
                log.append(
                    f"[ERROR] 动态地址身份不匹配：{hostname} 缺少预期 eth0 MAC 与 SN；跳过"
                )
                log.append(f"######## End of info collection for {hostname}")
                return log, result
            if expected_mac:
                actual_mac, mac_err, mac_rc = _ssh(
                    user, password, target,
                    "cat /sys/class/net/eth0/address 2>/dev/null",
                    project_output=project_output, scope=_ENVIRONMENT,
                )
                observed_mac = normalize_mac(actual_mac)
                if mac_rc != 0 or not observed_mac or observed_mac != expected_mac:
                    detail = _compact_error(mac_err) or actual_mac.strip() or "MAC 读取失败"
                    log.append(
                        f"[ERROR] 动态地址身份不匹配：通过 {target} 期望 eth0 MAC "
                        f"{dev['eth0_mac']}，实际 {detail}；跳过"
                    )
                    log.append(f"######## End of info collection for {hostname}")
                    return log, result
            if expected_sn:
                actual_sn_raw, sn_err, sn_rc = _ssh(
                    user, password, target,
                    "sn_v=$(decode-syseeprom 2>/dev/null | awk '/0x23/ {print $NF; exit}'); "
                    "[ -n \"$sn_v\" ] || sn_v=$(nv show platform 2>/dev/null | awk '/serial-number/ {print $NF; exit}'); "
                    "printf '%s\\n' \"$sn_v\"",
                    project_output=project_output, scope=_ENVIRONMENT,
                )
                observed_sn = _normalize_strict_observed_sn(actual_sn_raw)
                if sn_rc != 0 or not observed_sn or observed_sn != expected_sn:
                    detail = _compact_error(sn_err) or actual_sn_raw.strip() or "SN 读取失败"
                    log.append(
                        f"[ERROR] 动态地址身份不匹配：通过 {target} 期望硬件序列号 SN "
                        f"{expected_sn}，实际 {detail}；跳过"
                    )
                    log.append(f"######## End of info collection for {hostname}")
                    return log, result
        connect_target = target
        log.append(f"Able to use {target} ({label}) over SSH")
        break

    if connect_target is None:
        log.append(f"[ERROR] {hostname} 所有地址均不可达，跳过")
        log.append(f"######## End of info collection for {hostname}")
        return log, result

    # ── 从设备收集网络信息与身份核验（静态行若 CSV 提供 MAC/SN，取证失败、占位符或不符均 fail-closed 拒绝落盘）──
    def _read_checked(cmd):
        out, err, rc = _ssh(
            user, password, connect_target, cmd,
            project_output=project_output, scope=_ENVIRONMENT,
        )
        return out.strip(), err, rc

    def _read(cmd):
        val, _, _ = _read_checked(cmd)
        return val

    eth0_mac, eth0_mac_err, eth0_mac_rc = _read_checked("cat /sys/class/net/eth0/address 2>/dev/null")
    sn, sn_err, sn_rc = _read_checked(SN_CMD)

    if not dev.get("dynamic_dhcp"):
        raw_static_mac = str(dev.get("eth0_mac") or "").strip()
        expected_static_mac = normalize_mac(raw_static_mac)
        if raw_static_mac.casefold() not in device_identity.MAC_NA_WORDS and not expected_static_mac:
            log.append(
                f"[ERROR] 设备身份无法确认或不匹配：{hostname} 配置的 eth0 MAC {raw_static_mac!r} 格式无效；跳过"
            )
            log.append(f"######## End of info collection for {hostname}")
            return log, result
        if expected_static_mac and connect_target not in transition_ips:
            observed_static_mac = normalize_mac(eth0_mac)
            if eth0_mac_rc != 0 or not observed_static_mac or observed_static_mac != expected_static_mac:
                detail = _compact_error(eth0_mac_err) or eth0_mac or "MAC 读取失败或为空"
                log.append(
                    f"[ERROR] 设备身份无法确认或不匹配：通过 {connect_target} 期望 eth0 MAC "
                    f"{dev['eth0_mac']}，实际 {detail}；跳过"
                )
                log.append(f"######## End of info collection for {hostname}")
                return log, result

        raw_static_sn = str(dev.get("sn") or "").strip()
        if raw_static_sn.casefold() not in device_identity.SN_EMPTY_WORDS:
            expected_static_sn = _normalize_strict_observed_sn(raw_static_sn)
            if not expected_static_sn:
                log.append(
                    f"[ERROR] 设备身份无法确认或不匹配：{hostname} 配置的硬件序列号 SN {raw_static_sn!r} 格式无效；跳过"
                )
                log.append(f"######## End of info collection for {hostname}")
                return log, result
            observed_static_sn = _normalize_strict_observed_sn(sn)
            if connect_target in transition_ips:
                # Candidate loop already proved `expected_static_sn` via syseeprom/platform; if SN_CMD also
                # returned a non-empty value here, require it to agree as well.
                if sn and (not observed_static_sn or observed_static_sn != expected_static_sn):
                    log.append(
                        f"[ERROR] 设备身份无法确认或不匹配：通过 {connect_target} 期望硬件序列号 SN "
                        f"{expected_static_sn}，实际 {sn}；跳过"
                    )
                    log.append(f"######## End of info collection for {hostname}")
                    return log, result
            elif sn_rc != 0 or not observed_static_sn or observed_static_sn != expected_static_sn:
                detail = _compact_error(sn_err) or sn or "SN 读取失败或无效"
                log.append(
                    f"[ERROR] 设备身份无法确认或不匹配：通过 {connect_target} 期望硬件序列号 SN "
                    f"{expected_static_sn}，实际 {detail}；跳过"
                )
                log.append(f"######## End of info collection for {hostname}")
                return log, result

        raw_static_eth1_mac = str(dev.get("eth1_mac") or "").strip()
        if (
            dev.get("eth1_ip")
            and connect_target == dev.get("eth1_ip")
            and raw_static_eth1_mac.casefold() not in device_identity.MAC_NA_WORDS
        ):
            expected_static_eth1_mac = normalize_mac(raw_static_eth1_mac)
            if not expected_static_eth1_mac:
                log.append(
                    f"[ERROR] 设备身份无法确认或不匹配：{hostname} 配置的 eth1 MAC {raw_static_eth1_mac!r} 格式无效；跳过"
                )
                log.append(f"######## End of info collection for {hostname}")
                return log, result
            obs_eth1_raw, obs_eth1_err, obs_eth1_rc = _read_checked("cat /sys/class/net/eth1/address 2>/dev/null")
            obs_eth1_mac = normalize_mac(obs_eth1_raw)
            if obs_eth1_rc != 0 or not obs_eth1_mac or obs_eth1_mac != expected_static_eth1_mac:
                detail = _compact_error(obs_eth1_err) or obs_eth1_raw or "eth1 MAC 读取失败或为空"
                log.append(
                    f"[ERROR] 设备身份无法确认或不匹配：通过 {connect_target} 期望 eth1 MAC "
                    f"{dev['eth1_mac']}，实际 {detail}；跳过"
                )
                log.append(f"######## End of info collection for {hostname}")
                return log, result

    # ── startup.yaml（始终优先尝试免密 sudo -n；仅在明确可恢复的密码提示且提供密码时回退 sudo -S）──
    yaml_ok = False
    yaml_error = ""
    yaml_receipt = None
    identity_changed_during_backup = False
    yaml_cmd_nopass = f"sudo -n cat {shlex.quote(yaml_remote)}"
    yaml_out, yaml_err, yaml_rc = _ssh(
        user, password, connect_target, yaml_cmd_nopass, stdin_text=None,
        project_output=project_output, scope=_ENVIRONMENT,
        max_output_bytes=MAX_YAML_OUTPUT_BYTES, strict_utf8=True,
    )
    nopass_needs_pw = _sudo_nopass_can_retry_with_password(yaml_rc, yaml_err)
    sudo_halted_or_failed_reason = ""
    if nopass_needs_pw and password:
        halt = get_platform_auth_halt(slot, password)
        if halt is not None:
            yaml_rc = 1
            yaml_out = ""
            sudo_halted_or_failed_reason = (
                f"auth_halted ({slot}): cancelled sudo password attempt after {halt[0]}"
            )
        else:
            yaml_cmd_pass = f"sudo -S -p '' -- cat {shlex.quote(yaml_remote)}"

            def _run_sudo_pass():
                return _ssh(
                    user, password, connect_target, yaml_cmd_pass,
                    stdin_text=password + "\n",
                    project_output=project_output, scope=_ENVIRONMENT,
                    max_output_bytes=MAX_YAML_OUTPUT_BYTES, strict_utf8=True,
                )

            if slot in _PLATFORM_FIRST_PW_LOCKS and not is_platform_password_verified(slot):
                with _PLATFORM_FIRST_PW_LOCKS[slot]:
                    halt = get_platform_auth_halt(slot, password)
                    if halt is not None:
                        yaml_rc = 1
                        yaml_out = ""
                        sudo_halted_or_failed_reason = (
                            f"auth_halted ({slot}): cancelled sudo password attempt after {halt[0]}"
                        )
                    else:
                        yaml_out, yaml_err, yaml_rc = _run_sudo_pass()
                        if yaml_rc == 0:
                            mark_platform_password_verified(slot, password=password)
                        elif _is_sudo_auth_rejection(yaml_rc, yaml_err):
                            diag = _safe_ssh_diagnostic(yaml_err, password) or "sudo password rejected"
                            trip_platform_auth_halt(slot, "sudo_authentication_failed", diag, password=password)
                            sudo_halted_or_failed_reason = f"sudo_authentication_failed ({slot}): {diag}"
            else:
                yaml_out, yaml_err, yaml_rc = _run_sudo_pass()
                if yaml_rc == 0:
                    mark_platform_password_verified(slot, password=password)
                elif _is_sudo_auth_rejection(yaml_rc, yaml_err):
                    diag = _safe_ssh_diagnostic(yaml_err, password) or "sudo password rejected"
                    trip_platform_auth_halt(slot, "sudo_authentication_failed", diag, password=password)
                    sudo_halted_or_failed_reason = f"sudo_authentication_failed ({slot}): {diag}"

    yaml_text_valid_utf8 = True
    if yaml_rc == 0 and isinstance(yaml_out, str):
        if "\x00" in yaml_out:
            yaml_text_valid_utf8 = False
        else:
            try:
                yaml_out.encode("utf-8", errors="strict")
            except UnicodeEncodeError:
                yaml_text_valid_utf8 = False
    elif yaml_rc == 0 and not isinstance(yaml_out, str):
        yaml_text_valid_utf8 = False

    if sudo_halted_or_failed_reason:
        yaml_error = sudo_halted_or_failed_reason
        log.append(f"[WARN] 无法获取 startup.yaml：{yaml_error}")
    elif yaml_rc == 0 and not yaml_text_valid_utf8:
        yaml_error = "远端返回非法 UTF-8 或 NUL 字节，拒绝写入损坏备份"
        log.append(f"[WARN] 无法获取 startup.yaml：{yaml_error}")
    elif yaml_rc != 0 or not yaml_out.strip():
        yaml_error = yaml_err or f"远端命令退出码 {yaml_rc}，且没有返回 YAML 内容"
        if not password and nopass_needs_pw:
            yaml_error = (
                f"credentials_required_after_restart ({slot}): "
                f"{yaml_error}；SSH 公钥可用，但 sudo 需要密码，请重新运行并输入 SSH/sudo 共用密码"
            )
        log.append(f"[WARN] 无法获取 startup.yaml：{yaml_error}")
    elif _has_device_identity_changed_since_start(dev):
        yaml_error = "identity_changed_during_backup"
        identity_changed_during_backup = True
        log.append(
            f"[WARN] identity_changed_during_backup: {hostname} 采集中途设备身份 (SN/MAC) 已变更，隔离跳过落盘旧机配置"
        )
    else:
        yaml_receipt = _write_sensitive_backup_yaml(
            sub_dir, f"{hostname}.yaml", yaml_out,
        )
        log.append(f"Backup startup.yaml of {hostname}")
        yaml_ok = True

    # 单次 SSH 批量读取 eth0/eth1 IP、前缀、网关与 eth1 MAC（兼容单测逐条命令桩回退）
    batch_out, _batch_err, batch_rc = _read_checked(_BATCH_NET_META_CMD)
    parsed_meta = _parse_batched_net_meta(batch_out) if batch_rc == 0 else None
    if parsed_meta is not None:
        eth1_mac = parsed_meta["eth1_mac"]
        dev_eth0_ip = parsed_meta["eth0_ip"]
        dev_eth0_pfx = parsed_meta["eth0_pfx"]
        dev_eth0_gw = parsed_meta["eth0_gw"]
        dev_eth1_ip = parsed_meta["eth1_ip"]
        dev_eth1_pfx = parsed_meta["eth1_pfx"]
        dev_eth1_gw = parsed_meta["eth1_gw"]
    elif batch_rc == 0:
        eth1_mac = _read("cat /sys/class/net/eth1/address 2>/dev/null")
        dev_eth0_ip = _read(
            "ip -4 addr show eth0 2>/dev/null"
            " | awk '/inet / {split($2,a,\"/\"); print a[1]; exit}'"
        )
        dev_eth0_pfx = _read(
            "ip -4 addr show eth0 2>/dev/null"
            " | awk '/inet / {split($2,a,\"/\"); print a[2]; exit}'"
        )
        dev_eth0_gw = _read_mgmt_default_gateway(_read, "eth0")
        dev_eth1_ip = _read(
            "ip -4 addr show eth1 2>/dev/null"
            " | awk '/inet / {split($2,a,\"/\"); print a[1]; exit}'"
        )
        dev_eth1_pfx = _read(
            "ip -4 addr show eth1 2>/dev/null"
            " | awk '/inet / {split($2,a,\"/\"); print a[2]; exit}'"
        )
        dev_eth1_gw = _read_mgmt_default_gateway(_read, "eth1")
    else:
        eth1_mac = ""
        dev_eth0_ip = ""
        dev_eth0_pfx = ""
        dev_eth0_gw = ""
        dev_eth1_ip = ""
        dev_eth1_pfx = ""
        dev_eth1_gw = ""

    eth0_ip  = dev_eth0_ip  or dev["eth0_ip"]
    eth0_pfx = dev_eth0_pfx or dev["eth0_pfx"]
    eth0_gw  = dev_eth0_gw  or dev["eth0_gw"]
    eth1_ip  = dev_eth1_ip  or dev["eth1_ip"]
    eth1_pfx = dev_eth1_pfx or dev["eth1_pfx"]
    eth1_gw  = dev_eth1_gw  or dev["eth1_gw"]

    log.append(
        f"Collect eth0 of {hostname}: ip={eth0_ip} prefix={eth0_pfx}"
        f" gw={eth0_gw} mac={eth0_mac}"
    )
    if eth1_ip or eth1_mac:
        log.append(
            f"Collect eth1 of {hostname}: ip={eth1_ip} prefix={eth1_pfx}"
            f" gw={eth1_gw} mac={eth1_mac}"
        )

    # ── 序列号 ────────────────────────────────────────────────────────────────
    log.append(f"Collect SN of {hostname}: {sn or '(empty)'}")

    log.append(f"######## End of info collection for {hostname}")
    result = {
        "hostname": hostname,
        "fmt":      fmt,
        "sn":       sn,
        "eth0_ip":  eth0_ip,
        "eth0_pfx": eth0_pfx,
        "eth0_gw":  eth0_gw,
        "eth0_mac": eth0_mac,
        "eth1_ip":  eth1_ip,
        "eth1_pfx": eth1_pfx,
        "eth1_gw":  eth1_gw,
        "eth1_mac": eth1_mac,
        "has_eth1": bool(eth1_ip or eth1_mac),
        "yaml_ok":  yaml_ok,
        "yaml_error": yaml_error,
        "yaml_receipt": yaml_receipt,
    }
    if identity_changed_during_backup:
        result["identity_changed_during_backup"] = True
    return log, result

# ── 主流程 ────────────────────────────────────────────────────────────────────

MAX_PASSWORD_BYTES = 1024
MAX_PASSWORDS_JSON_BYTES = 8192
DEFAULT_BACKUP_MAX_WORKERS = 64
MIN_BACKUP_MAX_WORKERS = 1
MAX_BACKUP_MAX_WORKERS = 128


def _resolve_backup_max_workers():
    raw = (os.environ.get("HTTP_BACKUP_MAX_WORKERS") or "").strip()
    if not raw:
        return DEFAULT_BACKUP_MAX_WORKERS
    try:
        parsed = int(raw, 10)
    except ValueError:
        return DEFAULT_BACKUP_MAX_WORKERS
    return max(MIN_BACKUP_MAX_WORKERS, min(MAX_BACKUP_MAX_WORKERS, parsed))


def _read_password_fd(descriptor):
    """Read one web-supplied shared password from an inherited anonymous FD."""
    chunks = []
    total = 0
    try:
        while True:
            chunk = os.read(descriptor, min(4096, MAX_PASSWORD_BYTES + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > MAX_PASSWORD_BYTES:
                raise ValueError("密码超过 1024 bytes")
    except OSError as exc:
        raise ValueError(f"无法读取密码描述符：{exc}") from exc
    finally:
        try:
            os.close(descriptor)
        except OSError:
            pass
    payload = b"".join(chunks)
    if any(marker in payload for marker in (b"\x00", b"\r", b"\n")):
        raise ValueError("密码不能包含 NUL 或换行")
    try:
        return payload.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("密码不是有效 UTF-8") from exc


def _read_passwords_json_fd(descriptor):
    """Read per-platform `{"eth": "...", "ib": "...", "nvl": "..."}` JSON from FD."""
    chunks = []
    total = 0
    try:
        while True:
            chunk = os.read(descriptor, min(4096, MAX_PASSWORDS_JSON_BYTES + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > MAX_PASSWORDS_JSON_BYTES:
                raise ValueError("密码 JSON 超过 8192 bytes")
    except OSError as exc:
        raise ValueError(f"无法读取密码 JSON 描述符：{exc}") from exc
    finally:
        try:
            os.close(descriptor)
        except OSError:
            pass
    payload = b"".join(chunks)
    if b"\x00" in payload:
        raise ValueError("密码 JSON 不能包含 NUL")
    try:
        doc = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("密码 JSON 格式无效") from exc
    if not isinstance(doc, dict):
        raise ValueError("密码 JSON 必须是对象")
    unknown = set(doc) - {"eth", "spx", "ib", "nvl"}
    if unknown:
        raise ValueError(f"密码 JSON 含不支持的平台键：{sorted(unknown)}")
    normalized = {}
    for key in ("eth", "spx", "ib", "nvl"):
        raw_val = doc.get(key, "")
        if raw_val is None:
            raw_val = ""
        if not isinstance(raw_val, str):
            raise ValueError(f"密码 JSON 字段 {key} 必须是字符串")
        if len(raw_val.encode("utf-8")) > MAX_PASSWORD_BYTES:
            raise ValueError(f"密码 JSON 字段 {key} 超过 1024 bytes")
        if any(marker in raw_val for marker in ("\x00", "\r", "\n")):
            raise ValueError(f"密码 JSON 字段 {key} 不能包含 NUL 或换行")
        normalized[key] = raw_val
    return normalized


def _resolve_backup_passwords(
    eth_count, ib_count, nvl_count, shared_password, platform_passwords=None,
):
    """Resolve per-platform passwords without prompting in the Web worker path."""
    if platform_passwords is not None:
        return (
            platform_passwords.get("eth", "") or "",
            platform_passwords.get("ib", "") or "",
            platform_passwords.get("nvl", "") or "",
        )
    if shared_password is not None:
        return (shared_password,) * 3
    eth_password = (
        _ask_password(f"ETH 交换机（{DEFAULT_ETH_USER}）") if eth_count else ""
    )
    ib_password = (
        _ask_password(f"IB  交换机（{DEFAULT_IB_USER}）") if ib_count else ""
    )
    nvl_password = (
        _ask_password(f"NVL 交换机（{DEFAULT_NVL_USER}）") if nvl_count else ""
    )
    return eth_password or "", ib_password or "", nvl_password or ""

def _parse_retention_inventory_command(argv):
    """Parse the isolated read-only prepare / explicit approve workflow."""
    mode_flags = (
        "--prepare-retention-migration-inventory",
        "--approve-retention-migration-inventory",
    )
    if not any(
        arg == flag or arg.startswith(flag + "=")
        for arg in argv for flag in mode_flags
    ):
        if any(arg == "--retention-cap" or arg.startswith("--retention-cap=") for arg in argv):
            raise ValueError("production CLI does not expose a retention cap override")
        return None
    action = None
    destination = None
    assignments = {}
    index = 0
    while index < len(argv):
        arg = argv[index]
        matched_mode = None
        for flag, candidate in (
            (mode_flags[0], "prepare"), (mode_flags[1], "approve"),
        ):
            if arg == flag or arg.startswith(flag + "="):
                matched_mode = (flag, candidate)
                break
        if matched_mode is not None:
            flag, candidate = matched_mode
            if action is not None:
                raise ValueError("retention migration action may be selected only once")
            action = candidate
            if arg == flag:
                index += 1
                if index >= len(argv):
                    raise ValueError(f"{flag} requires a destination")
                destination = argv[index]
            else:
                destination = arg.split("=", 1)[1]
            if not destination:
                raise ValueError(f"{flag} requires a destination")
        elif arg == "--legacy-environment" or arg.startswith("--legacy-environment="):
            if arg == "--legacy-environment":
                index += 1
                if index >= len(argv):
                    raise ValueError("--legacy-environment requires BATCH=prod|air")
                value = argv[index]
            else:
                value = arg.split("=", 1)[1]
            if "=" not in value:
                raise ValueError("--legacy-environment requires BATCH=prod|air")
            name, environment = value.rsplit("=", 1)
            parsed = _parse_backup_batch_name(name)
            if not parsed["legacy_requires_inventory"] or environment not in {"prod", "air"}:
                raise ValueError("legacy assignment must bind a suffixless batch to prod or air")
            if name in assignments:
                raise ValueError("legacy batch environment was assigned more than once")
            assignments[name] = environment
        else:
            raise ValueError(f"unsupported retention migration argument: {arg}")
        index += 1
    if action is None or not destination or not assignments:
        raise ValueError("retention migration needs an action, destination, and assignments")
    return {
        "action": action, "destination": destination, "assignments": assignments,
    }


def _parse_args(argv):
    """Parse the intentionally small CLI without accepting silent typos."""
    auto_yes = False
    environment = "auto"
    environment_option = ""
    password_fd = None
    passwords_json_fd = None

    def select_environment(value, option):
        nonlocal environment, environment_option
        if environment_option and environment != value:
            raise ValueError(f"{option} 与 {environment_option} 冲突")
        environment = value
        environment_option = option
    index = 0
    while index < len(argv):
        arg = argv[index]
        if arg in ("-v", "--verbose"):
            raise ValueError(f"冗余详细日志开关 {arg} 已在 v3.1.22 统一移除")
        elif arg in ("-y", "--yes"):
            auto_yes = True
        elif arg == "--air":
            select_environment("air", "--air")
        elif arg == "--prod":
            select_environment("prod", "--prod")
        elif arg in ("--scope", "--type"):
            opt_label = arg
            index += 1
            if index >= len(argv):
                raise ValueError(f"{opt_label} 需要 auto/prod/air")
            value = argv[index].lower()
            if value not in {"auto", "prod", "air"}:
                raise ValueError(f"{opt_label} 只支持 auto/prod/air")
            select_environment(value, f"{opt_label} {value}")
        elif arg.startswith("--scope=") or arg.startswith("--type="):
            opt_label, raw_val = arg.split("=", 1)
            value = raw_val.lower()
            if value not in {"auto", "prod", "air"}:
                raise ValueError(f"{opt_label} 只支持 auto/prod/air")
            select_environment(value, f"{opt_label}={value}")
        elif arg == "--password-fd" or arg.startswith("--password-fd="):
            if arg == "--password-fd":
                index += 1
                if index >= len(argv):
                    raise ValueError("--password-fd 需要文件描述符")
                value = argv[index]
            else:
                value = arg.split("=", 1)[1]
            if not value.isascii() or not value.isdigit() or int(value) < 3:
                raise ValueError("--password-fd 必须是大于等于 3 的十进制文件描述符")
            if password_fd is not None:
                raise ValueError("--password-fd 只能指定一次")
            if passwords_json_fd is not None:
                raise ValueError("--password-fd 与 --passwords-json-fd 不能同时使用")
            password_fd = int(value)
        elif arg == "--passwords-json-fd" or arg.startswith("--passwords-json-fd="):
            if arg == "--passwords-json-fd":
                index += 1
                if index >= len(argv):
                    raise ValueError("--passwords-json-fd 需要文件描述符")
                value = argv[index]
            else:
                value = arg.split("=", 1)[1]
            if not value.isascii() or not value.isdigit() or int(value) < 3:
                raise ValueError("--passwords-json-fd 必须是大于等于 3 的十进制文件描述符")
            if passwords_json_fd is not None:
                raise ValueError("--passwords-json-fd 只能指定一次")
            if password_fd is not None:
                raise ValueError("--password-fd 与 --passwords-json-fd 不能同时使用")
            passwords_json_fd = int(value)
        elif arg in ("-h", "--help"):
            if passwords_json_fd is not None:
                return auto_yes, environment, True, password_fd, passwords_json_fd
            return auto_yes, environment, True, password_fd
        else:
            raise ValueError(f"不支持的参数：{arg}")
        index += 1
    if passwords_json_fd is not None:
        return auto_yes, environment, False, password_fd, passwords_json_fd
    return auto_yes, environment, False, password_fd


def _project_item(script_dir, local_name, project_name):
    local = Path(script_dir) / local_name
    pointer = Path(script_dir) / "project-files"
    if pointer.is_dir() and (local.is_symlink() or not local.exists()):
        return str(pointer / project_name)
    return str(local)


def _backup_root(script_dir):
    return _project_item(script_dir, "yaml-backup", "99-output-backup")


def _inventory_paths(script_dir, environment):
    """Select exactly one environment; never collect Production and AIR twice."""
    name = "02-devices_config.csv"
    path = _project_item(script_dir, name, name)
    if not os.path.isfile(path):
        raise FileNotFoundError(path)
    return [path]


def _activate_backup_exec_trace():
    try:
        import tools.exec_trace as _exec_trace
        _exec_trace.activate_for_script_cli(
            __file__,
            sys.argv[1:],
            http_root=Path(SCRIPT_DIR).resolve().parents[1],
        )
    except Exception:
        pass


def _emit_web_early_failure_marker(web_invocation: bool) -> None:
    if not web_invocation:
        return
    print(
        "[HTTP_ZTP_TASK_RESULT] "
        + json.dumps(
            {
                "schema_version": 1,
                "task": "yaml_backup",
                "state": "failed",
                "planned": 0,
                "succeeded": 0,
                "failed_count": 0,
                "failed_devices": [],
            },
            ensure_ascii=False,
            separators=(",", ":"),
        )
    )


def main():
    global _AUTO_YES, _ENVIRONMENT
    if cli_args is not None:
        cli_args.reject_retired_flag(
            sys.argv[1:], ("-v", "--verbose"), replacement=None, prog="yaml-collect.py",
        )
        cli_args.reject_retired_flag(
            sys.argv[1:], "--type", replacement="--scope", prog="yaml-collect.py",
        )
    elif "-h" not in sys.argv[1:] and "--help" not in sys.argv[1:]:
        for retired in ("-v", "--verbose", "--type"):
            if retired in sys.argv[1:] or any(a.startswith(f"{retired}=") for a in sys.argv[1:]):
                sys.stderr.write(f"yaml-collect.py: error: 参数 {retired} 已退役\n")
                sys.exit(2)
    try:
        migration_command = _parse_retention_inventory_command(sys.argv[1:])
    except ValueError as exc:
        print(f"[ERROR] {exc}")
        sys.exit(2)
    if migration_command is not None:
        _activate_backup_exec_trace()
        backup_root = _backup_root(SCRIPT_DIR)
        try:
            written = _write_legacy_retention_inventory(
                backup_root,
                migration_command["destination"],
                migration_command["assignments"],
                approve=migration_command["action"] == "approve",
            )
        except (OSError, ValueError, BackupRetentionError) as exc:
            print(f"[ERROR] retention migration inventory: {exc}")
            sys.exit(1)
        print(
            f"[OK] retention migration inventory {migration_command['action']}: "
            f"{written}"
        )
        return
    try:
        parsed_cli = _parse_args(sys.argv[1:])
        if len(parsed_cli) == 4:
            _AUTO_YES, requested_environment, show_help, password_fd = parsed_cli
            passwords_json_fd = None
        else:
            _AUTO_YES, requested_environment, show_help, password_fd, passwords_json_fd = parsed_cli
    except ValueError as exc:
        print(f"[ERROR] {exc}")
        print("使用 --help 查看用法")
        sys.exit(2)

    if show_help:
        for fd_to_close in (password_fd, passwords_json_fd):
            if fd_to_close is not None:
                try:
                    os.close(fd_to_close)
                except OSError:
                    pass
        print("""usage: yaml-collect.py [-y | --yes] [--air | --prod | --scope auto|prod|air]
                       [--password-fd FD | --passwords-json-fd FD]
       yaml-collect.py --prepare-retention-migration-inventory PATH \\
         --legacy-environment BATCH=prod|air [...]
       yaml-collect.py --approve-retention-migration-inventory PATH \\
         --legacy-environment BATCH=prod|air [...]

读取 setup 链接的 devices_config.csv，优先使用 SSH 公钥，必要时提示输入各类型
设备的共享密码，并把配置备份到带 prod/air 来源标记的时间戳目录。

默认从同 IP 设备的实际 hostname/eth0 MAC 自动判断当前可达环境；--scope
prod/air 可显式限定，--air/--prod 分别是 --scope air/prod 的短写。输出始终标记为
<timestamp>-prod-backup 或 <timestamp>-air-backup。""")
        return

    _activate_backup_exec_trace()
    web_invocation = (password_fd is not None) or (passwords_json_fd is not None)
    shared_password = None
    platform_passwords = None
    if password_fd is not None:
        try:
            shared_password = _read_password_fd(password_fd)
        except ValueError as exc:
            print(f"[ERROR] 无法读取 Web YAML Backup 密码：{exc}")
            sys.exit(2)
    elif passwords_json_fd is not None:
        try:
            platform_passwords = _read_passwords_json_fd(passwords_json_fd)
        except ValueError as exc:
            print(f"[ERROR] 无法读取 Web YAML Backup 平台密码：{exc}")
            sys.exit(2)

    prod_csv = _project_item(SCRIPT_DIR, "02-devices_config.csv", "02-devices_config.csv")
    if requested_environment == "auto":
        try:
            _ENVIRONMENT, probe_details = detect_environment(prod_csv)
        except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as exc:
            print(f"[ERROR] 无法自动判断当前可达环境：{exc}")
            print("        请检查 SSH 公钥，或用 --scope prod / --scope air 明确指定")
            _emit_web_early_failure_marker(web_invocation)
            sys.exit(1)
        print(f"[OK] 自动识别当前可达环境：{_ENVIRONMENT.upper()}")
        for item in probe_details:
            print(f"  probe {item}")
    else:
        _ENVIRONMENT = requested_environment
        print(f"[INFO] 用户限定环境：{_ENVIRONMENT.upper()}；逐台设备仍校验实际 hostname")

    try:
        csv_files = _inventory_paths(SCRIPT_DIR, _ENVIRONMENT)
    except FileNotFoundError as exc:
        print(f"[ERROR] 找不到 {_ENVIRONMENT.upper()} 设备清单：{exc}")
        _emit_web_early_failure_marker(web_invocation)
        sys.exit(1)

    all_devices = []
    for path in csv_files:
        try:
            devs = load_devices_csv(path)
        except (OSError, ValueError, csv.Error) as exc:
            print(f"[ERROR] 设备清单无法安全读取：{exc}")
            _emit_web_early_failure_marker(web_invocation)
            sys.exit(1)
        if _ENVIRONMENT == "air":
            devs = [dev for dev in devs if dev["fmt"] == "air"]
            apply_static_air_lease_fallbacks(
                devs,
                path,
                os.environ.get("DHCP_LEASES_FILE", "/var/lib/dhcp/dhcpd.leases"),
            )
            runtime, runtime_warnings = load_dynamic_air_backup_devices(
                path,
                os.environ.get("DHCP_LEASES_FILE", "/var/lib/dhcp/dhcpd.leases"),
            )
            devs.extend(runtime)
            for warning in runtime_warnings:
                print(f"  [WARN] AIR 动态设备 {warning}；本轮跳过")
        else:
            devs = [dev for dev in devs if dev["fmt"] != "air"]
        eth_n = sum(1 for d in devs if d["fmt"] == "eth")
        eth_spx_n = sum(1 for d in devs if d["fmt"] == "eth_spx")
        spx_n = sum(1 for d in devs if _backup_category(d["fmt"]) == "spx")
        air_n = sum(1 for d in devs if d["fmt"] == "air")
        ib_n  = sum(1 for d in devs if d["fmt"] == "ib")
        nvl_n = sum(1 for d in devs if d["fmt"] == "nvl")
        print(f"读取：{os.path.basename(path)}  eth {eth_n} 条，eth_spx {eth_spx_n} 条，spx {spx_n} 条，air {air_n} 条，ib {ib_n} 条，nvl {nvl_n} 条")
        all_devices.extend(devs)

    # 同 hostname 去重，保留第一次出现
    seen, unique = set(), []
    for d in all_devices:
        key = d["hostname"].lower()
        if key not in seen:
            seen.add(key)
            unique.append(d)
    all_devices = unique

    # A header-only or scope-filtered inventory is not a recoverable backup.
    # Reject it before a password prompt or private/publication tree is made.
    if not all_devices:
        print(
            f"[ERROR] {_ENVIRONMENT.upper()} 备份选中 0 台设备；"
            "未创建或发布空备份，请检查当前设备清单"
        )
        _emit_web_early_failure_marker(web_invocation)
        raise SystemExit(1)

    eth_n = sum(1 for d in all_devices if d["fmt"] == "eth")
    eth_spx_n = sum(1 for d in all_devices if d["fmt"] == "eth_spx")
    spx_n = sum(1 for d in all_devices if _backup_category(d["fmt"]) == "spx")
    air_n = sum(1 for d in all_devices if d["fmt"] == "air")
    ib_n  = sum(1 for d in all_devices if d["fmt"] == "ib")
    nvl_n = sum(1 for d in all_devices if d["fmt"] == "nvl")
    print(f"\n共 {len(all_devices)} 台设备（eth: {eth_n}，eth_spx: {eth_spx_n}，spx: {spx_n}，air: {air_n}，ib: {ib_n}，nvl: {nvl_n}）\n")

    # Web and scheduled runs share one per-network view. Publish counts, never credentials.
    progress_rows = {}
    for item in all_devices:
        network = _backup_category(item["fmt"])
        progress_rows.setdefault(network, dict(network=network, planned=0, succeeded=0, failed_count=0))["planned"] += 1

    def progress(phase, network=None):
        if os.environ.get("HTTP_ZTP_LIVE_PROGRESS") == "1":
            for key, row in progress_rows.items():
                if not network or network == key:
                    print("[HTTP_ZTP_PROGRESS] " + json.dumps(dict(row, phase=phase)), flush=True)

    progress("ssh")
    # ── 提示输入密码 ──────────────────────────────────────────────────────────
    password_kwargs = (
        {"platform_passwords": platform_passwords}
        if platform_passwords is not None
        else {}
    )
    eth_pass, ib_pass, nvl_pass = _resolve_backup_passwords(
        eth_n + eth_spx_n + air_n,
        ib_n,
        nvl_n,
        shared_password,
        **password_kwargs,
    )

    spx_pass = (platform_passwords or {}).get("spx", "") or ""
    if spx_n and platform_passwords is None and shared_password is None:
        spx_pass = _ask_password(f"SPX 交换机（{DEFAULT_ETH_USER}）") or ""

    if not _confirm("\n[Y/n] 开始收集？"):
        print("已取消")
        sys.exit(0)

    ts      = datetime.now().strftime("%Y%m%d_%H%M")
    suffix = f"-{_ENVIRONMENT}-backup"
    backup_root = _backup_root(SCRIPT_DIR)
    try:
        out_dir, final_out_dir = _stage_private_backup_tree(
            backup_root, f"{ts}{suffix}",
        )
    except (OSError, ValueError, BackupRetentionError) as exc:
        print(f"[ERROR] 无法初始化私有备份目录：{exc}")
        _emit_web_early_failure_marker(web_invocation)
        sys.exit(1)
    with _private_output_text(out_dir, "collection.json") as handle:
        json.dump({
            "schema_version": 1,
            "environment": _ENVIRONMENT,
            "inventory": os.path.basename(csv_files[0]),
            "collector": os.path.basename(__file__),
            "collected_at": datetime.now().astimezone().isoformat(timespec="seconds"),
            "planned_device_count": len(all_devices),
        }, handle, ensure_ascii=False, indent=2)
        handle.write("\n")

    reset_platform_auth_state()
    log_lock  = Lock()
    all_log   = ["##### Start backup #######"]
    info_rows = []
    failed_devices = []
    print()

    def worker(dev):
        log, result = collect_device(dev, out_dir, eth_pass, ib_pass, nvl_pass,
                                     **({"spx_pass": spx_pass} if spx_n else {}))
        with log_lock:
            all_log.extend(log)
        return dev, result, log

    progress("read startup.yaml")
    with ThreadPoolExecutor(max_workers=_resolve_backup_max_workers()) as executor:
        futures = {executor.submit(worker, dev): dev for dev in all_devices}
        for future in as_completed(futures):
            dev, result, device_log = future.result()
            family = _backup_category(dev["fmt"])
            progress_rows[family]["succeeded" if result and result["yaml_ok"] else "failed_count"] += 1
            progress("save", family)
            if result:
                sn_str   = f"  sn={result['sn']}" if result["sn"] else ""
                mac_str  = f"  eth0_mac={result['eth0_mac']}"
                if result["eth1_mac"]:
                    mac_str += f"  eth1_mac={result['eth1_mac']}"
                yaml_tag = ""
                if not result["yaml_ok"]:
                    yaml_reason = _compact_error(result.get("yaml_error")) or "原因未知"
                    yaml_tag = f"  [YAML备份失败: {yaml_reason}]"
                    failed_devices.append({
                        "hostname": result["hostname"],
                        "operation": "yaml_backup",
                        "reason": yaml_reason,
                    })
                status = "[OK]  " if result["yaml_ok"] else "[WARN]"
                print(f"{status} {result['hostname']}{sn_str}{mac_str}{yaml_tag}")
                info_rows.append(result)
            else:
                for line in device_log:
                    if (
                        line.startswith("[ERROR] SSH host key changed")
                        or line.startswith("offered_fingerprint=")
                        or line.startswith("rm -- ")
                    ):
                        print(line)
                print(f"[FAIL] {dev['hostname']} （所有地址不可达）")
                reason = (
                    _compact_error(" | ".join(device_log[-3:]))
                    or "所有候选地址不可达"
                )
                failed_devices.append({
                    "hostname": dev["hostname"],
                    "operation": "connect",
                    "reason": reason,
                })

    # ── 正式备份目录发布前二次复核设备身份：隔离采集中途更换 MAC/SN 的旧机配置 ──
    changed_during_backup_hosts = set()
    info_by_hn = {r["hostname"].casefold(): r for r in info_rows}
    for dev in all_devices:
        hn_fold = dev["hostname"].casefold()
        r_row = info_by_hn.get(hn_fold)
        already_flagged = bool(r_row and r_row.get("identity_changed_during_backup"))
        if already_flagged or _has_device_identity_changed_since_start(dev, fallback_csv_paths=csv_files):
            changed_during_backup_hosts.add(hn_fold)
            staged_yaml = os.path.join(out_dir, _backup_category(dev["fmt"]), f"{dev['hostname']}.yaml")
            if os.path.lexists(staged_yaml):
                try:
                    os.unlink(staged_yaml)
                except OSError:
                    pass
            if r_row is not None:
                r_row["yaml_ok"] = False
                r_row["yaml_error"] = "identity_changed_during_backup"
                r_row["yaml_receipt"] = None
                r_row["identity_changed_during_backup"] = True
            if not already_flagged:
                msg = (
                    f"[WARN] identity_changed_during_backup: {dev['hostname']} "
                    "正式发布前复核发现设备身份 (SN/MAC) 已变更，隔离跳过把旧机配置发布为新机最新备份"
                )
                all_log.append(msg)
                print(msg)
            failed_devices = [
                item for item in failed_devices
                if item["hostname"].casefold() != hn_fold
            ]
            failed_devices.append({
                "hostname": dev["hostname"],
                "operation": "yaml_backup",
                "reason": "identity_changed_during_backup",
            })

    all_log.append("##### Finish backup #######")

    # ── 写 backup.log ─────────────────────────────────────────────────────────
    log_file = os.path.join(out_dir, "backup.log")
    with _private_output_text(out_dir, "backup.log") as f:
        f.write("\n".join(all_log) + "\n")
    print(f"\n日志：{final_out_dir / 'backup.log'}")

    # ── 写 devices_config.csv（template 列替换为 sn）─────────────────────────
    csv_file = os.path.join(out_dir, "devices_config.csv")
    with _private_output_text(out_dir, "devices_config.csv", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["hostname", "type", "sn",
                         "eth0_ip", "eth0_pfx", "eth0_gw", "eth0_mac",
                         "eth1_ip", "eth1_pfx", "eth1_gw", "eth1_mac"])
        order = {d["hostname"].lower(): i for i, d in enumerate(all_devices)}
        for r in sorted(info_rows, key=lambda x: order.get(x["hostname"].lower(), 9999)):
            if r.get("identity_changed_during_backup"):
                continue
            writer.writerow([
                r["hostname"], r["fmt"], r["sn"],
                r["eth0_ip"], r["eth0_pfx"], r["eth0_gw"], r["eth0_mac"],
                r["eth1_ip"], r["eth1_pfx"], r["eth1_gw"], r["eth1_mac"],
            ])
    yaml_ok_n  = sum(1 for r in info_rows if r["yaml_ok"])
    yaml_fail_n = len(info_rows) - yaml_ok_n
    reach_fail_n = len(all_devices) - len(info_rows)
    print(f"设备信息收集成功：{len(info_rows)} 台，不可达：{reach_fail_n} 台")
    print(f"YAML 备份成功：{yaml_ok_n} 台，备份失败：{yaml_fail_n} 台")
    if yaml_fail_n and not any((eth_pass, spx_pass, ib_pass, nvl_pass)):
        print(
            "[HINT] 本次未输入密码；若 SSH 公钥登录正常但设备没有免密 sudo，"
            "请重新运行并输入对应设备类型的 SSH/sudo 共用密码。"
        )
    print(f"设备信息：{final_out_dir / 'devices_config.csv'}")

    # ── 全部收集完成后，读取两个 CSV 文件进行比对 ────────────────────────────
    expected_unchanged = [
        d for d in all_devices
        if d["hostname"].casefold() not in changed_during_backup_hosts
    ]
    compare_csv_files(csv_files, csv_file, out_dir, expected_devices=expected_unchanged)

    failed_devices.sort(key=lambda item: item["hostname"].casefold())
    state = "success"
    if failed_devices:
        state = "partial" if yaml_ok_n else "failed"
    task_result = {
        "schema_version": 1,
        "task": "yaml_backup",
        "state": state,
        "planned": len(all_devices),
        "succeeded": yaml_ok_n,
        "failed_count": len(failed_devices),
        "failed_devices": failed_devices,
    }
    failed = {item["hostname"].casefold() for item in failed_devices}
    for row in progress_rows.values():
        row["failed_count"] = row["succeeded"] = 0
    for device in all_devices:
        family = _backup_category(device["fmt"])
        progress_rows[family]["failed_count" if device["hostname"].casefold() in failed else "succeeded"] += 1
    if state != "failed":
        progress("publish")
        migration_inventory = (
            Path(backup_root).resolve(strict=True).parent
            / f".{Path(backup_root).resolve(strict=True).name}.retention-migration.json"
        )
        retention = _publish_and_retain_backup_batch(
            backup_root, out_dir, final_out_dir.name,
            environment=_ENVIRONMENT,
            migration_inventory=(
                migration_inventory if migration_inventory.exists() else None
            ),
        )
        for warning in retention["retention_blocked_by_last_copy"]:
            print(
                "[WARN] retention_blocked_by_last_copy "
                f"batch={warning['batch']} devices={','.join(warning['devices'])}"
            )
        print(f"[OK] 已发布配置备份：{final_out_dir}")
    progress("complete")
    print(
        "[HTTP_ZTP_TASK_RESULT] "
        + json.dumps(task_result, ensure_ascii=False, separators=(",", ":"))
    )
    if state == "failed":
        raise SystemExit(1)


# ── 对比函数 ──────────────────────────────────────────────────────────────────

# (col_key in collected CSV, src_key in source dict, display label)
_COMPARE_FIELDS = [
    ("sn",       "sn",       "SN"),
    ("eth0_ip",  "eth0_ip",  "ETH0 IP"),
    ("eth0_pfx", "eth0_pfx", "ETH0 prefix"),
    ("eth0_gw",  "eth0_gw",  "ETH0 GW"),
    ("eth0_mac", "eth0_mac", "ETH0 MAC"),
    ("eth1_ip",  "eth1_ip",  "ETH1 IP"),
    ("eth1_pfx", "eth1_pfx", "ETH1 prefix"),
    ("eth1_gw",  "eth1_gw",  "ETH1 GW"),
    ("eth1_mac", "eth1_mac", "ETH1 MAC"),
]

def _compress_missing_hosts(names):
    try:
        from tools.hostname_ranges import compress
    except ModuleNotFoundError:
        return sorted(names)
    return compress(names)


def compare_csv_files(src_csv_paths, collected_csv_path, out_dir, expected_devices=None):
    """
    读取两个 CSV 文件进行比对：
      src_csv_paths      : 提供的源 CSV 文件路径列表（输入）
      collected_csv_path : 本次收集写出的 devices_config.csv（输出）
    源 CSV 中为空的字段跳过对比。
    """
    print("\n" + "─" * 60)
    print("对比：提供的 CSV  vs  收集到的 CSV")
    print("─" * 60)

    # 读取源 CSV（使用已有的 load_devices_csv，按 hostname 建索引）
    src_map = {}
    if expected_devices is not None:
        for dev in expected_devices:
            src_map[dev["hostname"].lower()] = dev
    else:
        for p in src_csv_paths:
            for dev in load_devices_csv(p):
                src_map[dev["hostname"].lower()] = dev

    # 读取收集到的 CSV（列名唯一，可用 DictReader）
    col_map = {}
    with open(collected_csv_path, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            hn = (row.get("hostname") or "").strip()
            if hn:
                col_map[hn.lower()] = {k: (v or "").strip() for k, v in row.items()}

    diff_lines = [
        f"# 对比报告",
        f"# 源文件   : {', '.join(os.path.basename(p) for p in src_csv_paths)}",
        f"# 收集文件 : {os.path.basename(collected_csv_path)}",
        "",
    ]
    diffs = 0
    ok    = 0

    # ── 1. 已收集设备：逐字段对比 ────────────────────────────────────────────
    for hn_lower, col in sorted(col_map.items()):
        hostname = col.get("hostname", hn_lower)
        src = src_map.get(hn_lower)
        if src is None:
            msg = f"[WARN] {hostname}：在源 CSV 中未找到对应记录"
            print(msg); diff_lines.append(msg)
            diffs += 1
            continue

        host_diffs = []
        for col_key, src_key, label in _COMPARE_FIELDS:
            cv = col.get(col_key, "")
            sv = (src.get(src_key) or "").strip()
            if not sv:
                continue  # 源 CSV 未填该字段，跳过
            if "mac" in col_key:
                cv = normalize_mac(cv) or cv.strip().casefold()
                sv = normalize_mac(sv) or sv.strip().casefold()
            elif col_key == "sn":
                cv = cv.strip().upper()
                sv = sv.strip().upper()
            if cv != sv:
                host_diffs.append(f"  {label:14s}  收集={cv!r:22s}  源CSV={sv!r}")

        if host_diffs:
            header = f"[DIFF] {hostname}"
            print(header); diff_lines.append(header)
            for d in host_diffs:
                print(d); diff_lines.append(d)
            diffs += 1
        else:
            line = f"[OK]   {hostname}"
            print(line); diff_lines.append(line)
            ok += 1

    # ── 2. 源 CSV 有但未成功收集（不可达）的设备 ─────────────────────────────
    missing = [d["hostname"] for d in src_map.values()
               if d["hostname"].lower() not in col_map]
    if missing:
        diff_lines.append("")
        diff_lines.append("# 源 CSV 中存在但未成功收集（不可达）：")
        for hn in _compress_missing_hosts(missing):
            msg = f"[MISS] {hn}"
            print(msg); diff_lines.append(msg)
        diffs += len(missing)

    # ── 汇总 ─────────────────────────────────────────────────────────────────
    print("─" * 60)
    summary = f"结果：{ok} 台一致，{diffs} 台存在差异或未收集"
    print(summary)
    diff_lines.extend(["", summary])

    diff_file = os.path.join(out_dir, "diff.log")
    with _private_output_text(out_dir, "diff.log") as f:
        f.write("\n".join(diff_lines) + "\n")
    print(f"差异报告：{diff_file}")


if __name__ == "__main__":
    main()
