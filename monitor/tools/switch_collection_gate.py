#!/usr/bin/env python3
"""Shared cooldown gate for managed automatic and page Switch collection."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import csv
import io
import fcntl
import json
import math
import os
from pathlib import Path
import stat
import sys
import tempfile
import time
from typing import Callable, Iterable, Mapping, Optional


HTTP_ROOT = Path(__file__).resolve().parents[2]
# active_project_identity imports project_contract when it runs: the worker imports this gate before it
# puts tools/ first and then imports its own interval authorities from project_contract (its import order
# and its fail-closed import errors are pinned).  Appended, never prepended, so nothing in tools/ may
# shadow a name here.
if str(HTTP_ROOT / "tools") not in sys.path:
    sys.path.append(str(HTTP_ROOT / "tools"))
DEFAULT_STATUS_DIR = HTTP_ROOT / "monitor/status"
COOLDOWN_SECONDS = 10 * 60
YAML_BACKUP_COLLECTION_KEY = "yaml-backup"
STATE_SCHEMA = 2
STATE_NAME = ".switch-collection-cooldown.json"
LOCK_NAME = ".switch-collection-cooldown.lock"
YAML_BACKUP_STATE_NAME = ".yaml-backup-cooldown.json"
YAML_BACKUP_LOCK_NAME = ".yaml-backup-cooldown.lock"
COLLECTION_KEYS_BY_SCOPE = {
    "air": ("air-ethernet",),
    "prod": ("prod-ethernet", "prod-spx", "prod-infiniband", "prod-nvlink"),
    "all": (
        "air-ethernet", "prod-ethernet", "prod-spx", "prod-infiniband", "prod-nvlink",
    ),
}
VALID_COLLECTION_KEYS = frozenset(
    (*COLLECTION_KEYS_BY_SCOPE["all"], YAML_BACKUP_COLLECTION_KEY)
)


class CollectionGateError(RuntimeError):
    """The shared gate could not be evaluated safely."""


class CollectionGateCancelled(CollectionGateError):
    """A caller cancelled while waiting for the shared gate."""


class NoActiveProjectError(CollectionGateError):
    """DAY0-Prepare/activate-project does not exist: there is no project to collect for (R-016 §6)."""


@dataclass(frozen=True)
class GateDecision:
    allowed: bool
    reason: str
    remaining_seconds: int = 0
    last_success_at: Optional[str] = None
    next_allowed_at: Optional[str] = None


def active_project_identity(http_root: Path = HTTP_ROOT) -> str:
    """The real directory of the project DAY0-Prepare/activate-project selects (R-016 §5.1).

    A collection cycle resolves it once, at its start, and keeps it for the whole cycle (R-016 §6).
    No pointer raises NoActiveProjectError (the worker skips that cycle); an invalid pointer raises
    CollectionGateError with the pointer's own reason.  The project is never inferred from where a
    project file's link resolves: a project input may itself be a link elsewhere (R-014 第 3 条).
    """
    from project_contract import active_project_dir

    try:
        project = active_project_dir(http_root)
    except ValueError as exc:  # project_contract.ActiveProjectPointerError
        raise CollectionGateError(f"invalid active project pointer: {exc}") from exc
    if project is None:
        raise NoActiveProjectError("没有激活的项目")
    return str(project)


def _parse_csv_fields(line: str, max_fields: Optional[int] = None) -> list[str]:
    """Parse RFC-4180 fields (optionally stopping after `max_fields`) without adding a runtime import."""
    fields: list[str] = []
    field: list[str] = []
    quoted = False
    index = 0
    while index < len(line):
        character = line[index]
        if quoted:
            if character == '"':
                if index + 1 < len(line) and line[index + 1] == '"':
                    field.append('"')
                    index += 1
                else:
                    quoted = False
            else:
                field.append(character)
        elif character == ",":
            fields.append("".join(field))
            field = []
            if max_fields is not None and len(fields) == max_fields:
                return fields
        elif character == '"':
            if field:
                raise CollectionGateError("invalid quote in active inventory")
            quoted = True
        else:
            field.append(character)
        index += 1
    if quoted:
        raise CollectionGateError("unterminated quote in active inventory")
    fields.append("".join(field))
    return fields


def _first_two_csv_fields(line: str) -> tuple[str, str]:
    """Parse the first two RFC-4180 fields without adding a runtime import."""
    fields = _parse_csv_fields(line, max_fields=2)
    if len(fields) < 2:
        raise CollectionGateError("active inventory row lacks hostname/type fields")
    return fields[0], fields[1]


def _legacy_schema1_devices_lines(project_dir: Path, devices: Path) -> Optional[list[str]]:
    """Admit only a genuine validated schema-1 parent release predating inputs['devices']."""
    output_dir = project_dir / "99-output-ztp"
    if os.path.lexists(output_dir / "current"):
        return None
    try:
        parent_path = output_dir / "current-release.json"
        parent_stat = parent_path.lstat()
        if (
            not stat.S_ISREG(parent_stat.st_mode)
            or parent_stat.st_nlink != 1
            or not 0 < parent_stat.st_size <= 4 * 1024 * 1024
        ):
            return None
        parent = json.loads(parent_path.read_text(encoding="utf-8"))
        if (
            not isinstance(parent, dict)
            or type(parent.get("schema_version")) is not int
            or parent["schema_version"] != 1
            or not isinstance(parent.get("inputs"), dict)
            or "devices" in parent["inputs"]
        ):
            return None
        try:
            from generation_report import validate_parent_release_basis
        except ModuleNotFoundError as exc:
            if exc.name != "generation_report":
                raise
            from tools.generation_report import validate_parent_release_basis
        validate_parent_release_basis(parent, project_dir.name)
        global_path = project_dir / "01-global.yaml"
        global_stat = global_path.lstat()
        if not stat.S_ISREG(global_stat.st_mode) or global_stat.st_nlink != 1:
            return None
        import hashlib
        global_bytes = global_path.read_bytes()
        if hashlib.sha256(global_bytes).hexdigest() != parent["inputs"].get("global"):
            try:
                from tools.project_contract import compute_global_yaml_domain_hashes, safe_load_global_yaml
                cur_doc = safe_load_global_yaml(global_bytes.decode("utf-8-sig", errors="strict"))
                cur_dom = compute_global_yaml_domain_hashes(cur_doc)
                if cur_dom.get("ztp_delivery_sha256") != parent.get("ztp_delivery_sha256"):
                    return None
            except Exception:
                return None
        devices_stat = devices.lstat()
        if not stat.S_ISREG(devices_stat.st_mode) or devices_stat.st_nlink != 1:
            return None
        return devices.read_text(encoding="utf-8-sig", errors="strict").splitlines()
    except Exception:
        return None


def migrate_link_history(project: Path, *, dry_run: bool = False) -> dict[str, int]:
    """Split legacy CSV batches once, retaining original files and unique per-port ownership."""
    from tools import device_identity, fs_atomic

    root = project / "99-output-monitor"
    old = root / "ethernet/spx-link"
    counts = {"eth_spx": 0, "spx": 0, "skipped": 0}
    sources = [old]
    if project.parent.name == "DAY0-Prepare":
        local = project.parent.parent / "ethernet/monitor"
        legacy = local / "spx-link"
        if (legacy.is_dir() and not legacy.is_symlink() and not local.is_symlink()
                and (local / "project-files").resolve() == project.resolve()):
            sources.append(legacy)
    if not any(path.is_dir() for path in sources):
        return counts
    if any(path.is_symlink() for path in (root, root / "ethernet", old, root / "spectrumX")):
        raise ValueError(f"unsafe legacy link directory: {old}")
    aliases = device_identity.read_device_aliases(project / "04-device-aliases.csv")
    names = {}
    shorts = {}
    with (project / "02-devices_config.csv").open(encoding="utf-8-sig", newline="") as stream:
        for row in csv.DictReader(stream):
            name = (row.get("hostname") or "").strip()
            kind = (row.get("type") or "").strip().casefold()
            if not name or name.startswith("#"):
                continue
            key = device_identity.normalize_alias_token(name)
            names[key] = (name, kind) if key not in names else None
            shorts.setdefault(device_identity.short_key(name), set()).add(key)

    paths = {"eth_spx": root / "ethernet/eth_spx-link", "spx": root / "spectrumX/spx-link"}
    batches = {batch.name: batch for source in sources for batch in source.glob("????????-????.csv")}
    for batch in sorted(batches.values()):
        if batch.is_symlink() or not batch.is_file():
            continue
        try:
            datetime.strptime(batch.stem, "%Y%m%d-%H%M")
        except ValueError:
            continue
        rows = {"eth_spx": [], "spx": []}
        seen = set()
        assigned = {}
        for network, path in paths.items():
            previous = path / "history" / batch.name
            if any(p.is_symlink() for p in (path, previous.parent, previous)):
                raise ValueError(f"unsafe link history path: {previous}")
            if previous.is_file():
                with previous.open(encoding="utf-8-sig", newline="") as prior:
                    for record in csv.DictReader(prior):
                        fields = {str(k).strip().casefold(): v for k, v in record.items()}
                        key = device_identity.normalize_alias_token(fields["hostname"])
                        identity = (aliases.alias_to_canonical.get(key, key), fields["interface"].strip().casefold())
                        assigned[identity] = network
        with batch.open(encoding="utf-8-sig", newline="") as stream:
            reader = csv.reader(stream)
            header = next(reader, [])
            cols = [x.strip().casefold() for x in header]
            if "hostname" not in cols or "interface" not in cols:
                counts["skipped"] += 1
                continue
            host, port = cols.index("hostname"), cols.index("interface")
            for row in reader:
                if len(row) != len(header):
                    counts["skipped"] += 1
                    continue
                key = device_identity.normalize_alias_token(row[host])
                if key not in names:
                    key = aliases.alias_to_canonical.get(key, key)
                if key not in names and "." not in key and len(shorts.get(key, ())) == 1:
                    key = next(iter(shorts[key]))
                owner = names.get(key)
                identity = (key, row[port].strip().casefold())
                if (not owner or not identity[1] or identity in seen
                        or owner[1] not in device_identity.SPX_TYPES | {"eth_spx"}):
                    counts["skipped"] += 1
                    continue
                network = "eth_spx" if owner[1] == "eth_spx" else "spx"
                if assigned.get(identity, network) != network:
                    counts["skipped"] += 1
                    continue
                row[host] = owner[0]
                seen.add(identity)
                rows[network].append(row)
                counts[network] += 1
        if dry_run:
            continue
        for network, selected in rows.items():
            destination = paths[network] / "history" / batch.name
            if not selected or destination.exists():
                continue
            destination.parent.mkdir(parents=True, exist_ok=True)
            out = io.StringIO(newline="")
            csv.writer(out, lineterminator="\n").writerows([header, *selected])
            fs_atomic.atomic_write_text(destination, out.getvalue())
    if counts["skipped"]:
        print(f"[Link history] {counts['skipped']} unresolved or duplicate rows retained in original files", file=sys.stderr)
    return counts


def collector_inventory(directory: Path, area: str) -> tuple[Path, Path | None]:
    """Return the network inventory and, for a local selector, its project master."""
    name = {"ethernet": "eth.csv", "spx": "spx.csv", "infiniband": "ib.csv", "nvlink": "nvsw.csv"}[area]
    pointer = directory / "project-files"
    if not pointer.is_dir():
        if pointer.is_symlink() or pointer.exists():
            raise ValueError(f"{pointer}: invalid monitoring project link")
        return directory / name, None
    from tools import inventory_subset
    project = pointer.resolve(strict=True)
    active = directory.parent.parent / "DAY0-Prepare/activate-project"
    if active.is_dir() and project != active.resolve():
        raise ValueError(f"{pointer}: not the active monitoring project")
    selected = inventory_subset.network_path(directory, project, name)
    return selected, project / inventory_subset.MASTER if selected.parent == directory else None


def with_server_inventory(directory: Path, area: str, payload: bytes, *, effective: bytes | None = None) -> bytes:
    """Attach the independently selected Ubuntu rows before the worker freezes this lane."""
    kind = {"ethernet": "bcm", "spx": "minerva"}.get(area)
    if not kind:
        return payload
    name = f"{kind}.csv"
    pointer = directory / "project-files"
    if pointer.is_dir():
        from tools import inventory_subset
        source = inventory_subset.network_path(directory, pointer.resolve(), name)
    else:
        source = directory / name
        if not source.is_file():
            return payload
    raw = list(csv.reader(io.StringIO(payload.decode("utf-8-sig"))))
    if effective is not None:
        if source.parent == directory and pointer.is_dir():
            effective = inventory_subset.restrict_payload(effective, source)
        servers = list(csv.reader(io.StringIO(effective.decode("utf-8-sig"))))
    else:
        with source.open(encoding="utf-8-sig", newline="") as stream:
            servers = list(csv.reader(stream))
    if not raw or not servers or raw[0] != servers[0]:
        raise ValueError(f"{source}: incompatible inventory header")
    idx = raw[0].index("type")
    def is_server(row):
        return len(row) > idx and row[idx].strip().casefold() == f"server_{kind}"
    selected = [row for row in servers[1:] if is_server(row)]
    remaining = [row for row in raw if not is_server(row)]
    if not selected and len(remaining) == len(raw):
        return payload
    out = io.StringIO(newline="")
    csv.writer(out, lineterminator="\n").writerows(remaining + selected)
    return out.getvalue().encode("utf-8")


def project_inventory_targets(project: str, scope: str, *, include_servers: bool = True) -> Optional[tuple[str, ...]]:
    """Return collector-eligible inventory hostnames, excluding jump transports.

    ``None`` is reserved for synthetic/test identities whose inventory is not
    present.  A real active project is resolved through
    :func:`active_project_identity`, so a present but malformed inventory must
    still fail closed.
    """
    allowed = {
        "air": frozenset(("air",)),
        "prod": frozenset(("eth", "eth_spx", "spx", "spx_leaf", "spx_spine", "server_bcm", "server_minerva", "ib", "nvl")),
        "all": frozenset(("air", "eth", "eth_spx", "spx", "spx_leaf", "spx_spine", "server_bcm", "server_minerva", "ib", "nvl")),
    }
    try:
        accepted = allowed[scope]
        if not include_servers:
            accepted = accepted - {"server_bcm", "server_minerva"}
    except KeyError as exc:
        raise CollectionGateError(f"invalid collection scope: {scope}") from exc
    project_dir = Path(project)
    devices = project_dir / "02-devices_config.csv"
    try:
        committed = False
        for name in ("current-release.json", "current"):
            try:
                (project_dir / "99-output-ztp" / name).lstat()
            except FileNotFoundError:
                continue
            committed = True
        if committed:
            try:
                from project_contract import release_inventory_for_csv
            except ModuleNotFoundError as exc:
                if exc.name != "project_contract":
                    raise
                from tools.project_contract import release_inventory_for_csv
            try:
                selected = release_inventory_for_csv(devices)
                if selected is None:
                    raise ValueError("committed inventory authority is unavailable")
                devices_lines = selected.effective_payload.decode(
                    "utf-8-sig", errors="strict"
                ).splitlines()
                canonical_devices = selected.source_path.resolve(strict=False)
            except ValueError:
                legacy_lines = _legacy_schema1_devices_lines(project_dir, devices)
                if legacy_lines is None:
                    raise
                devices_lines = legacy_lines
                canonical_devices = devices.resolve(strict=False)
        else:
            if not devices.is_file():
                return None
            devices_lines = devices.read_text(
                encoding="utf-8-sig", errors="strict"
            ).splitlines()
            canonical_devices = devices.resolve(strict=False)
    except CollectionGateError:
        raise
    except (OSError, UnicodeError, ValueError, ImportError) as exc:
        raise CollectionGateError(f"cannot read active inventory: {devices}: {exc}") from exc

    # R-016 §10.2 (decision E, owner 2026-11-04): the ib rows come from the project's own ib.csv when
    # independent; when absent or pointing to 02-devices_config.csv, they come from the bound 02 payload.
    ib_inventory = project_dir / "ib.csv"
    sources: list[tuple[Path, Optional[list[str]], frozenset[str]]] = [
        (devices, devices_lines, accepted)
    ]
    if (project_dir / ".devices-classified.json").is_file() and "ib.csv" in json.loads(
        (project_dir / ".devices-classified.json").read_text(encoding="utf-8")
    ):
        # Published mini/AIR scope comes from the effective parent, not a raw projection.
        from tools import inventory_subset
        try:
            for name in inventory_subset.NETWORK_TYPES:
                name += ".csv"
                inventory_subset.network_path(project_dir, project_dir, name)
        except (ValueError, OSError) as exc:
            raise CollectionGateError(str(exc)) from exc
    elif (
        "ib" in accepted
        and os.path.lexists(ib_inventory)
        and ib_inventory.resolve(strict=False) != canonical_devices
    ):
        sources = [
            (devices, devices_lines, accepted - {"ib"}),
            (ib_inventory, None, frozenset(("ib",))),
        ]
    targets = []
    for inventory, preloaded_lines, types in sources:
        try:
            lines = (
                preloaded_lines
                if preloaded_lines is not None
                else inventory.read_text(encoding="utf-8-sig", errors="strict").splitlines()
            )
            header_line_idx = next(
                (
                    idx
                    for idx, raw_line in enumerate(lines)
                    if raw_line.strip() and not raw_line.lstrip().startswith("#")
                ),
                None,
            )
            if header_line_idx is None:
                raise CollectionGateError(f"active inventory is empty: {inventory}")
            header = tuple(
                value.strip().casefold() for value in _parse_csv_fields(lines[header_line_idx])
            )
            if (
                len(header) < 2
                or header[0] != "hostname"
                or header.count("type") != 1
            ):
                raise CollectionGateError(
                    f"active inventory must begin with hostname and contain type: {inventory}"
                )
            type_idx = header.index("type")
            for line in lines[header_line_idx + 1 :]:
                if not line.strip() or line.lstrip().startswith("#"):
                    continue
                row_fields = _parse_csv_fields(line, max_fields=type_idx + 1)
                if len(row_fields) <= type_idx:
                    raise CollectionGateError("active inventory row lacks hostname/type fields")
                hostname, device_type = row_fields[0], row_fields[type_idx]
                hostname = hostname.strip()
                device_type = device_type.strip().casefold()
                if hostname and not hostname.startswith("#") and device_type in types:
                    targets.append(hostname)
        except CollectionGateError:
            raise
        except (OSError, UnicodeError, ValueError) as exc:
            raise CollectionGateError(f"cannot read active inventory: {inventory}: {exc}") from exc
    return tuple(dict.fromkeys(targets))


def open_project_inventory(project: str | Path):
    """Return committed `SelectedReleaseInventory` (including projected pure-monitor identities) or `None`."""
    project_dir = Path(project)
    devices = project_dir / "02-devices_config.csv"
    try:
        from project_contract import release_inventory_for_csv
    except ModuleNotFoundError as exc:
        if exc.name != "project_contract":
            raise
        from tools.project_contract import release_inventory_for_csv
    try:
        return release_inventory_for_csv(devices)
    except (OSError, UnicodeError, ValueError) as exc:
        raise CollectionGateError(f"cannot read active inventory: {devices}: {exc}") from exc


def capture_dispatched_device_identities(
    inventory_or_csv_bytes: object,
    hostnames: Optional[Iterable[str]] = None,
):
    """Capture per-device dispatched identity snapshot via `project_contract` (`R25-28`)."""
    try:
        from project_contract import capture_dispatched_device_identities as _capture
    except ModuleNotFoundError as exc:
        if exc.name != "project_contract":
            raise
        from tools.project_contract import capture_dispatched_device_identities as _capture
    return _capture(inventory_or_csv_bytes, hostnames)


def filter_unchanged_dispatched_devices(
    snapshot: Mapping[str, object],
    current_csv_bytes: object,
):
    """Filter dispatched devices whose `(type, sn, eth0_mac, eth1_mac)` remained unchanged (`R25-28`)."""
    try:
        from project_contract import filter_unchanged_dispatched_devices as _filter
    except ModuleNotFoundError as exc:
        if exc.name != "project_contract":
            raise
        from tools.project_contract import filter_unchanged_dispatched_devices as _filter
    return _filter(snapshot, current_csv_bytes)


def _iso_at(epoch: float) -> str:
    try:
        value = float(epoch)
        if not math.isfinite(value):
            raise ValueError("timestamp is not finite")
        return (
            datetime.fromtimestamp(value).astimezone()
            .isoformat(timespec="seconds")
        )
    except (OSError, OverflowError, ValueError) as exc:
        raise CollectionGateError(
            f"invalid collection timestamp epoch: {epoch!r}"
        ) from exc


def collection_keys_for_scope(scope: str) -> tuple[str, ...]:
    """Return the fixed collection domains covered by a page/manual scope."""
    try:
        return COLLECTION_KEYS_BY_SCOPE[scope]
    except KeyError as exc:
        raise CollectionGateError(f"invalid collection scope: {scope}") from exc


def _read_state(path: Path) -> Optional[dict]:
    descriptor = -1
    try:
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(path, flags)
        metadata = os.fstat(descriptor)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_nlink != 1
            or metadata.st_size > 64 * 1024
        ):
            raise CollectionGateError(f"invalid cooldown state file: {path}")
        with os.fdopen(descriptor, "r", encoding="utf-8") as stream:
            descriptor = -1
            payload = json.load(stream)
    except FileNotFoundError:
        return None
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        raise CollectionGateError(f"cannot read cooldown state {path}: {exc}") from exc
    finally:
        if descriptor >= 0:
            os.close(descriptor)
    # Schema 1 stored one project-wide timestamp.  It cannot be mapped to the
    # four independent collection domains without guessing, so ignore it and
    # let the next collection rebuild trustworthy schema-2 state.
    if isinstance(payload, dict) and payload.get("schema_version") == 1:
        return None
    if (
        not isinstance(payload, dict)
        or payload.get("schema_version") != STATE_SCHEMA
        or not isinstance(payload.get("project"), str)
        or not isinstance(payload.get("successes"), dict)
    ):
        raise CollectionGateError(f"invalid cooldown state schema: {path}")
    successes = payload["successes"]
    if any(key not in VALID_COLLECTION_KEYS for key in successes):
        raise CollectionGateError(f"invalid cooldown state collection key: {path}")
    for key, record in successes.items():
        raw_epoch = record.get("successful_epoch") if isinstance(record, dict) else None
        if (
            not isinstance(record, dict)
            or isinstance(raw_epoch, bool)
            or not isinstance(raw_epoch, (int, float))
            or not math.isfinite(float(raw_epoch))
            or not isinstance(record.get("successful_at"), str)
            or len(record["successful_at"]) > 128
        ):
            raise CollectionGateError(
                f"invalid cooldown state record for {key}: {path}"
            )
        try:
            _iso_at(float(raw_epoch))
        except CollectionGateError as exc:
            raise CollectionGateError(
                f"invalid cooldown state record for {key}: {path}"
            ) from exc
    return payload


def _write_state(path: Path, payload: dict) -> None:
    descriptor, temporary_name = tempfile.mkstemp(
        prefix="." + path.name.removeprefix(".") + ".", dir=path.parent,
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(payload, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)
        directory_fd = os.open(path.parent, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        temporary.unlink(missing_ok=True)


class CollectionGate:
    """Serialize one collection lane while cooling down its domains independently."""

    def __init__(
        self,
        project: str,
        scope: str,
        *,
        collection_keys: Optional[tuple[str, ...]] = None,
        enforce_cooldown: bool = True,
        status_dir: Path = DEFAULT_STATUS_DIR,
        cooldown_seconds: int = COOLDOWN_SECONDS,
        clock: Callable[[], float] = time.time,
        lock_wait_seconds: float = 0.0,
        cancel_check: Optional[Callable[[], bool]] = None,
        wait_callback: Optional[Callable[[GateDecision], None]] = None,
        sleeper: Callable[[float], None] = time.sleep,
        poll_seconds: float = 1.0,
        monotonic: Callable[[], float] = time.monotonic,
        lane: Optional[str] = None,
    ) -> None:
        if not project:
            raise CollectionGateError("collection project identity is empty")
        scope_keys = collection_keys_for_scope(scope)
        if cooldown_seconds < 0:
            raise CollectionGateError("collection cooldown cannot be negative")
        requested_keys = scope_keys if collection_keys is None else collection_keys
        selected = tuple(dict.fromkeys(requested_keys))
        regular_selection = bool(selected) and all(key in scope_keys for key in selected)
        yaml_backup_selection = selected == (YAML_BACKUP_COLLECTION_KEY,)
        if not (regular_selection or yaml_backup_selection):
            raise CollectionGateError(
                f"invalid collection keys for scope {scope}: {selected}"
            )
        self.project = project
        self.scope = scope
        self.collection_keys = selected
        inferred_lane = "backup" if yaml_backup_selection else "collection"
        self.lane = inferred_lane if lane is None else lane
        if self.lane not in {"collection", "backup"}:
            raise CollectionGateError(f"invalid collection gate lane: {self.lane}")
        if self.lane != inferred_lane:
            raise CollectionGateError(
                f"collection keys {selected} do not belong to {self.lane} lane"
            )
        self.state_name = (
            YAML_BACKUP_STATE_NAME if self.lane == "backup" else STATE_NAME
        )
        self.lock_name = (
            YAML_BACKUP_LOCK_NAME if self.lane == "backup" else LOCK_NAME
        )
        self.enforce_cooldown = bool(enforce_cooldown)
        self.status_dir = Path(status_dir)
        self.cooldown_seconds = int(cooldown_seconds)
        self.clock = clock
        try:
            self.lock_wait_seconds = float(lock_wait_seconds)
            self.poll_seconds = float(poll_seconds)
        except (TypeError, ValueError) as exc:
            raise CollectionGateError("invalid collection gate wait interval") from exc
        if (
            not math.isfinite(self.lock_wait_seconds)
            or self.lock_wait_seconds < 0
            or not math.isfinite(self.poll_seconds)
            or self.poll_seconds <= 0
        ):
            raise CollectionGateError("invalid collection gate wait interval")
        self.cancel_check = cancel_check
        self.wait_callback = wait_callback
        self.sleeper = sleeper
        self.poll_seconds = max(self.poll_seconds, 0.05)
        self.monotonic = monotonic
        self._lock_fd = -1
        self.decision = GateDecision(False, "not_entered")

    def _check_cancelled(self) -> None:
        if self.cancel_check is not None and self.cancel_check():
            raise CollectionGateCancelled("collection gate wait was cancelled")

    def _announce_wait(self) -> None:
        if self.wait_callback is not None:
            self.wait_callback(self.decision)

    def __enter__(self) -> "CollectionGate":
        lock_path = self.status_dir / self.lock_name
        flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        try:
            self.status_dir.mkdir(parents=True, exist_ok=True)
            self._lock_fd = os.open(lock_path, flags, 0o600)
            metadata = os.fstat(self._lock_fd)
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
                raise CollectionGateError(f"invalid collection gate lock: {lock_path}")
            os.fchmod(self._lock_fd, 0o600)
            wait_deadline = float(self.monotonic()) + self.lock_wait_seconds
            while True:
                try:
                    fcntl.flock(self._lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    now = float(self.monotonic())
                    wait_remaining = max(0.0, wait_deadline - now)
                    self.decision = GateDecision(
                        False, "busy", int(math.ceil(wait_remaining)),
                    )
                    if self.lock_wait_seconds <= 0 or wait_remaining <= 0:
                        os.close(self._lock_fd)
                        self._lock_fd = -1
                        return self
                    self._announce_wait()
                    self._check_cancelled()
                    self.sleeper(min(self.poll_seconds, wait_remaining))

            state = _read_state(self.status_dir / self.state_name)
            if state is None and self.lane == "backup":
                # Schema 2 originally stored YAML backup success beside Switch
                # collection successes.  Read that record once as a migration
                # fallback so an upgrade cannot erase an active backup cooldown.
                legacy = _read_state(self.status_dir / STATE_NAME)
                if (
                    legacy is not None
                    and YAML_BACKUP_COLLECTION_KEY in legacy["successes"]
                ):
                    state = {
                        **legacy,
                        "successes": {
                            YAML_BACKUP_COLLECTION_KEY:
                                legacy["successes"][YAML_BACKUP_COLLECTION_KEY],
                        },
                    }
            if (
                self.enforce_cooldown
                and state is not None
                and state["project"] == self.project
            ):
                now = float(self.clock())
                cooling: list[tuple[int, float, str]] = []
                for key in self.collection_keys:
                    record = state["successes"].get(key)
                    if record is None:
                        break
                    last_epoch = float(record["successful_epoch"])
                    remaining = max(
                        0,
                        int(math.ceil(
                            last_epoch + self.cooldown_seconds - now
                        )),
                    )
                    if remaining <= 0:
                        break
                    cooling.append((
                        remaining, last_epoch, record["successful_at"],
                    ))
                if len(cooling) == len(self.collection_keys):
                    # A multi-domain manual request is skipped only while all
                    # requested domains remain in cooldown.  Cooldown is never
                    # waited under the global lock; callers receive the skip
                    # immediately and can decide when to request another run.
                    remaining, last_epoch, successful_at = min(
                        cooling, key=lambda item: item[0],
                    )
                    self.decision = GateDecision(
                        False,
                        "cooldown",
                        remaining,
                        successful_at,
                        _iso_at(last_epoch + self.cooldown_seconds),
                    )
                    return self
            self.decision = GateDecision(True, "allowed")
            return self
        except OSError as exc:
            if self._lock_fd >= 0:
                try:
                    os.close(self._lock_fd)
                except OSError:
                    pass
                self._lock_fd = -1
            raise CollectionGateError(
                f"cannot acquire collection gate {lock_path}: {exc}"
            ) from exc
        except Exception:
            if self._lock_fd >= 0:
                try:
                    os.close(self._lock_fd)
                except OSError:
                    pass
                self._lock_fd = -1
            raise

    def mark_success(self) -> str:
        if self._lock_fd < 0 or not self.decision.allowed:
            raise CollectionGateError("cannot commit a collection without an active gate")
        try:
            epoch = float(self.clock())
            successful_at = _iso_at(epoch)
            state_path = self.status_dir / self.state_name
            state = _read_state(state_path)
            if state is None and self.lane == "backup":
                legacy = _read_state(self.status_dir / STATE_NAME)
                if (
                    legacy is not None
                    and YAML_BACKUP_COLLECTION_KEY in legacy["successes"]
                ):
                    state = {
                        **legacy,
                        "successes": {
                            YAML_BACKUP_COLLECTION_KEY:
                                legacy["successes"][YAML_BACKUP_COLLECTION_KEY],
                        },
                    }
            successes = {}
            if state is not None and state["project"] == self.project:
                successes.update(state["successes"])
            for key in self.collection_keys:
                successes[key] = {
                    "successful_epoch": epoch,
                    "successful_at": successful_at,
                }
            _write_state(
                state_path,
                {
                    "schema_version": STATE_SCHEMA,
                    "project": self.project,
                    "successes": successes,
                    "cooldown_seconds": self.cooldown_seconds,
                },
            )
            return successful_at
        except CollectionGateError:
            raise
        except OSError as exc:
            raise CollectionGateError(
                f"cannot write collection gate state: {exc}"
            ) from exc

    def __exit__(self, _type, _value, _traceback) -> None:
        if self._lock_fd >= 0:
            release_error = None
            try:
                fcntl.flock(self._lock_fd, fcntl.LOCK_UN)
            except OSError as exc:
                release_error = exc
            finally:
                try:
                    os.close(self._lock_fd)
                except OSError as exc:
                    release_error = release_error or exc
                self._lock_fd = -1
            if release_error is not None and _value is None:
                raise CollectionGateError(
                    f"cannot release collection gate: {release_error}"
                ) from release_error
