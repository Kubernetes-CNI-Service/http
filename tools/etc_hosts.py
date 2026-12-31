"""Manage one project's verified device entries in an explicit hosts file."""

from contextlib import ExitStack, contextmanager
import csv
import fcntl
import hashlib
import io
import ipaddress
import os
from pathlib import Path
import re
import secrets
import stat
import sys

if __package__:
    from .device_identity import short_key
else:  # 11-load.py admits only its installed tools/ directory.
    from device_identity import short_key


_LIMIT = 4 * 1024 * 1024
_MASTER_INVENTORY = "02-devices_config.csv"
_MARKER = re.compile(rb"# (BEGIN|END) http-ztp devices ([^\s#/]+)")
_MARKER_LIKE = re.compile(rb"\s*#\s*(?:BEGIN|END)\s+http-ztp\s+devices\b", re.I)
_LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")


def _handoff_pipe_limit(descriptor, access):
    if (type(descriptor) is not int or descriptor < 3
            or not stat.S_ISFIFO(os.fstat(descriptor).st_mode)):
        raise ValueError("invalid handoff pipe")
    flags = fcntl.fcntl(descriptor, fcntl.F_GETFL)
    if flags & os.O_ACCMODE != access or not flags & os.O_NONBLOCK:
        raise ValueError("expected dedicated nonblocking handoff endpoint")
    # A producer that writes before the parent waits must use one atomic
    # record and must never wait for the parent to drain a full pipe.
    limit = min(4096, os.fpathconf(descriptor, "PC_PIPE_BUF"))
    if limit < 2:
        raise ValueError("handoff pipe has no usable record limit")
    return limit


def _handoff_path_bytes(path):
    raw = os.fsencode(path)
    if (not raw.startswith(b"/") or any(part in (b"", b".", b"..") for part in raw[1:].split(b"/"))
            or any(value < 32 or value == 127 for value in raw)):
        raise ValueError("expected one canonical absolute path")
    return raw


def write_handoff_path(writer, path):
    """Offer one private locator on a new nonblocking pipe; leave FD custody to caller."""
    try:
        limit = _handoff_pipe_limit(writer, os.O_WRONLY)
        frame = _handoff_path_bytes(path) + b"\n"
        return len(frame) <= limit and os.write(writer, frame) == len(frame)
    except (OSError, TypeError, ValueError):
        return False


def read_handoff_path(reader):
    """Consume a single bounded locator plus EOF; never open or trust the reported path."""
    try:
        limit = _handoff_pipe_limit(reader, os.O_RDONLY)
        frame = os.read(reader, limit + 1)
        # A live writer, trailing data or multiple frames cannot establish a receipt.
        if len(frame) > limit or not frame.endswith(b"\n") or os.read(reader, 1):
            return None
        return Path(os.fsdecode(_handoff_path_bytes(frame[:-1])))
    except (OSError, TypeError, ValueError):
        return None


@contextmanager
def _held_parent(parent, *, owner_uid=None, private=True):
    """Open each literal directory in order without following links."""
    owner_uid = os.geteuid() if owner_uid is None else owner_uid
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    with ExitStack() as stack:
        descriptor = os.open("/", flags)
        stack.callback(os.close, descriptor)
        for part in parent.parts[1:]:
            descriptor = os.open(part, flags, dir_fd=descriptor)
            stack.callback(os.close, descriptor)
            info = os.fstat(descriptor)
            if info.st_uid not in (0, owner_uid) or info.st_mode & 0o022:
                raise ValueError("untrusted hosts directory")
        info = os.fstat(descriptor)
        if info.st_uid != owner_uid or (private and stat.S_IMODE(info.st_mode) != 0o700):
            raise ValueError("this private H4 slice requires an owned 0700 parent")
        yield descriptor


def _stamp(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _source_ok(info, *, owner_uid=None):
    return (stat.S_ISREG(info.st_mode) and info.st_uid == (os.geteuid() if owner_uid is None else owner_uid)
            and info.st_nlink == 1 and not info.st_mode & 0o7022
            and info.st_size <= _LIMIT)


@contextmanager
def _held_private_snapshot(path, *, exact_mode=None, parent_identity=None, owner_uid=None, private_parent=True):
    """Yield bounded current bytes only with the private parent and file held."""
    path = Path(path)
    if path.anchor != "/" or not path.name or ".." in path.parts:
        raise ValueError("missing literal private snapshot path")
    # Keep private caller semantics unchanged. Only the verified operator's
    # inventory can come from a non-private (still non-writable-by-others) project.
    parent_args = {} if owner_uid is None and private_parent else dict(owner_uid=owner_uid, private=private_parent)
    with _held_parent(path.parent, **parent_args) as directory_fd, ExitStack() as stack:
        actual_parent = os.fstat(directory_fd)
        if parent_identity is not None and (actual_parent.st_dev, actual_parent.st_ino) != parent_identity:
            raise ValueError("private snapshot is not in the caller's held directory")
        before = os.stat(path.name, dir_fd=directory_fd, follow_symlinks=False)
        if not _source_ok(before, owner_uid=owner_uid) or (exact_mode is not None and stat.S_IMODE(before.st_mode) != exact_mode):
            raise ValueError("invalid private snapshot")
        descriptor = os.open(
            path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory_fd
        )
        stack.callback(os.close, descriptor)
        if _stamp(before) != _stamp(os.fstat(descriptor)):
            raise ValueError("private snapshot changed before reading")
        with os.fdopen(os.dup(descriptor), "rb") as stream:
            raw = stream.read(_LIMIT + 1)
        with _held_parent(path.parent, **parent_args) as final_directory_fd:
            directory = os.fstat(directory_fd)
            current = os.fstat(final_directory_fd)
            final_named = os.stat(path.name, dir_fd=final_directory_fd, follow_symlinks=False)
            if (len(raw) != before.st_size or (directory.st_dev, directory.st_ino) != (current.st_dev, current.st_ino)
                    or _stamp(before) != _stamp(final_named) or _stamp(before) != _stamp(os.fstat(descriptor))):
                raise ValueError("private snapshot or parent changed")
            yield raw


def read_bound_master_inventory(project, expected_sha256, *, operator_uid=None):
    """Project rows from the exact master in a private owned project, never a derived table."""
    if not isinstance(expected_sha256, str) or not re.fullmatch("[0-9a-f]{64}", expected_sha256):
        return None
    try:
        custody = {} if operator_uid is None else dict(owner_uid=operator_uid, private_parent=False)
        with _held_private_snapshot(Path(project) / _MASTER_INVENTORY, **custody) as raw:
            return project_bound_master_rows(raw, expected_sha256)
    except (OSError, ValueError, TypeError):
        return None


_SOURCE_METADATA_COLUMNS = frozenset(
    {"source_yaml_b64", "source_yaml_sha256", "source_fields_sha256"}
)
_REPEATABLE_GROUP_COLUMNS = frozenset(
    {
        "netmask",
        "vlan_id",
        "svi_ip",
        "vrr_ip",
        "vrr_mac",
        "vlan_ports",
        "evpn_vrf",
        "evpn_l3vni",
        "evpn_l3vlan",
        "dhcp_relay",
        "evpn_l2vni",
        "evpn_l2vlan",
        "vni",
    }
)
_SHORT_ROW_SERVER_TYPES = frozenset({"server", "server_mgmt", "server_ufm", "server_bcm", "server_minerva"})


def project_bound_master_rows(raw, expected_sha256):
    """Project only a caller-admitted master's exact bytes; never discover another inventory."""
    try:
        if type(raw) is not bytes or not raw or hashlib.sha256(raw).hexdigest() != expected_sha256:
            return None
        rows = csv.reader(io.StringIO(raw.decode("utf-8-sig"), newline=""), strict=True)
        columns = [field.strip().casefold() for field in next(rows, ())]
        if (
            not columns
            or any(not field for field in columns)
            or columns.count("hostname") != 1
            or columns.count("eth0_ip") != 1
            or ("type" in columns and columns.count("type") != 1)
            or any(columns.count(col) > 1 for col in set(columns) if col not in _REPEATABLE_GROUP_COLUMNS)
        ):
            return None
        hostname, eth0_ip = columns.index("hostname"), columns.index("eth0_ip")
        type_idx = columns.index("type") if "type" in columns else None
        has_metadata = any(col in _SOURCE_METADATA_COLUMNS for col in columns)
        min_len = max(idx for idx in (hostname, eth0_ip, type_idx) if idx is not None) + 1
        projected, seen = [], set()
        for row in rows:
            if not any(field.strip() for field in row):
                continue
            if len(row) > len(columns) or len(row) < min_len:
                return None
            if has_metadata and len(row) != len(columns):
                return None
            if len(row) < len(columns):
                if type_idx is None or row[type_idx].strip().casefold() not in _SHORT_ROW_SERVER_TYPES:
                    return None
                row = list(row) + [""] * (len(columns) - len(row))
            name = row[hostname].strip()
            key = name.casefold()
            if not name or key in seen:
                return None
            seen.add(key)
            projected.append({"hostname": name, "eth0_ip": row[eth0_ip].strip()})
        return tuple(projected) if projected else None
    except (OSError, UnicodeError, ValueError, TypeError, csv.Error):
        return None


def _incoming(rows, verified_device_names):
    """Validate all verified source values before planning any write."""
    incoming = []
    for row in rows:
        name = row["hostname"]
        if name not in verified_device_names:
            continue
        value = row["eth0_ip"].strip()
        if not value or value.casefold() == "na":
            continue
        if "%" in value:
            raise ValueError("interface scope cannot be written to hosts")
        # R-004 imports authoritative LOAD eth0 IPv4, not a new IPv6 entry.
        # The existing hosts parser still preserves and indexes both families.
        address = str(ipaddress.IPv4Interface(value).ip).encode("ascii")
        if len(name) > 253 or not all(_LABEL.fullmatch(label) for label in name.rstrip(".").split(".")):
            raise ValueError("invalid verified hostname")
        full = name.encode("ascii")
        short = short_key(name).encode("ascii")
        aliases = (full, short) if b"." in full.rstrip(b".") else (full,)
        incoming.append((address, aliases))
    return incoming


def _name_keys(value):
    canonical = value.lower().rstrip(b".")
    return {canonical, canonical.split(b".", 1)[0]}


class _CollisionIndex:
    def __init__(self):
        self.addresses = set()
        self.literal_names = set()
        self.keys = set()

    def add(self, address, aliases):
        self.addresses.add(address)
        for alias in aliases:
            self.literal_names.add(alias.lower().rstrip(b"."))
            self.keys.update(_name_keys(alias))

    def conflict(self, address, aliases):
        if address in self.addresses:
            return "ip"
        full = aliases[0].lower().rstrip(b".")
        if b"." in full and full in self.literal_names:
            return "name"
        if any(self.keys & _name_keys(alias) for alias in aliases):
            return "short"
        return None


def _render(source, project, incoming):
    """Find proper paired blocks and append only noncolliding entries."""
    if b"\0" in source:
        raise ValueError("invalid hosts bytes")
    lines = source.split(b"\n")
    opened = None
    seen_projects = set()
    target_end = None
    existing = _CollisionIndex()
    for index, line in enumerate(lines):
        header = _MARKER.fullmatch(line)
        if header:
            kind, key = header.groups()
            if index == len(lines) - 1:
                raise ValueError("unfinished hosts marker")
            if kind == b"BEGIN":
                if opened is not None or key in seen_projects:
                    raise ValueError("overlapping or duplicate hosts blocks")
                opened = key
                seen_projects.add(key)
            elif key != opened:
                raise ValueError("mismatched hosts block")
            else:
                if key == project:
                    target_end = index
                opened = None
        elif _MARKER_LIKE.match(line):
            raise ValueError("malformed hosts marker")
        else:
            fields = line.partition(b"#")[0].split()
            if not fields:
                continue
            try:
                address = str(ipaddress.ip_address(fields[0].decode("ascii"))).encode("ascii")
            except ValueError:
                # Unrecognized unmanaged text is preserved byte-for-byte.
                if opened is not None:
                    raise ValueError("invalid managed hosts entry")
                continue
            existing.add(address, fields[1:])
    if opened is not None:
        raise ValueError("unclosed hosts block")

    additions, planned = [], []
    batch = _CollisionIndex()
    for address, aliases in incoming:
        name = aliases[0].decode("ascii")
        collision = existing.conflict(address, aliases)
        if collision:
            planned.append((name, "skipped", "existing_" + collision))
            continue
        collision = batch.conflict(address, aliases)
        if collision:
            planned.append((name, "skipped", "batch_" + collision))
            continue
        batch.add(address, aliases)
        planned.append((name, "added", "added"))
        additions.append(b" ".join((address, *aliases)))
    if not additions:
        return source, planned
    if target_end is not None:
        lines[target_end:target_end] = additions
    elif not source or source.endswith(b"\n"):
        lines[-1:-1] = [b"# BEGIN http-ztp devices " + project, *additions,
                        b"# END http-ztp devices " + project]
    else:
        raise ValueError("cannot append without changing existing bytes")
    return b"\n".join(lines), planned


def _unlink_still_owned_stage(directory_fd, name, stage_fd):
    """Remove the staged name only while it identifies the inode we hold."""
    held = os.fstat(stage_fd)
    try:
        named = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
        if (stat.S_ISREG(named.st_mode)
                and (named.st_dev, named.st_ino) == (held.st_dev, held.st_ino)):
            os.unlink(name, dir_fd=directory_fd)
    except FileNotFoundError:
        pass


class _ReplacementStatus:
    __slots__ = ("committed",)

    def __init__(self):
        self.committed = False


def _replace(parent, directory_fd, leaf, source_fd, before, content, *, status, open_parent):
    name = ".h4-hosts-" + secrets.token_hex(16)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    with ExitStack() as descriptors, ExitStack() as cleanup:
        temporary_fd = os.open(name, flags, 0o600, dir_fd=directory_fd)
        descriptors.callback(os.close, temporary_fd)
        cleanup.callback(_unlink_still_owned_stage, directory_fd, name, temporary_fd)
        with os.fdopen(os.dup(temporary_fd), "wb") as stream:
            stream.write(content)
        metadata = os.fstat(temporary_fd)
        if (metadata.st_uid, metadata.st_gid) != (before.st_uid, before.st_gid):
            os.fchown(temporary_fd, before.st_uid, before.st_gid)
        os.fchmod(temporary_fd, stat.S_IMODE(before.st_mode))
        os.fsync(temporary_fd)
        staged = os.fstat(temporary_fd)
        named = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
        if (not _source_ok(staged) or staged.st_size != len(content)
                or _stamp(staged) != _stamp(named)
                or (staged.st_mode, staged.st_uid, staged.st_gid)
                != (before.st_mode, before.st_uid, before.st_gid)):
            raise ValueError("staged hosts file changed")
        with open_parent(parent) as current_fd:
            original_dir, current_dir = os.fstat(directory_fd), os.fstat(current_fd)
            if (original_dir.st_dev, original_dir.st_ino) != (current_dir.st_dev, current_dir.st_ino):
                raise ValueError("hosts parent changed")
            current = os.stat(leaf, dir_fd=directory_fd, follow_symlinks=False)
            if _stamp(before) != _stamp(current) or _stamp(before) != _stamp(os.fstat(source_fd)):
                raise ValueError("hosts target changed")
            if (_stamp(staged) != _stamp(os.fstat(temporary_fd))
                    or _stamp(staged) != _stamp(os.stat(name, dir_fd=directory_fd,
                                                      follow_symlinks=False))):
                raise ValueError("staged hosts name rebound before replacement")
            os.replace(name, leaf, src_dir_fd=directory_fd, dst_dir_fd=directory_fd)
            status.committed = True
            cleanup.pop_all()


def _update_managed_hosts(hosts_path, project, rows, verified_device_names, observations, *, open_parent):
    status = _ReplacementStatus()
    try:
        path = Path(hosts_path)
        if not path.is_absolute() or path.anchor != "/" or not path.name or ".." in path.parts:
            return "refused"
        project = project.encode("utf-8")
        if len(project) > 255 or not re.fullmatch(rb"[^\s#/\x00-\x1f\x7f]+", project):
            return "refused"
        incoming = _incoming(rows, verified_device_names)
        with open_parent(path.parent) as directory_fd, ExitStack() as stack:
            before = os.stat(path.name, dir_fd=directory_fd, follow_symlinks=False)
            if not _source_ok(before):
                return "refused"
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
            source_fd = os.open(path.name, flags, dir_fd=directory_fd)
            stack.callback(os.close, source_fd)
            if _stamp(before) != _stamp(os.fstat(source_fd)):
                return "refused"
            with os.fdopen(os.dup(source_fd), "rb") as stream:
                source = stream.read(_LIMIT + 1)
            if (len(source) != before.st_size or _stamp(before) != _stamp(os.fstat(source_fd))
                    or _stamp(before) != _stamp(os.stat(path.name, dir_fd=directory_fd,
                                                      follow_symlinks=False))):
                return "refused"
            rendered, planned = _render(source, project, incoming)
            observations.extend(planned)
            if rendered == source:
                return "unchanged"
            if len(rendered) > _LIMIT:
                return "refused"
            _replace(path.parent, directory_fd, path.name, source_fd, before, rendered,
                     status=status, open_parent=open_parent)
            return "updated"
    except OSError:
        # A close failure cannot undo a successful namespace replacement.
        return "updated" if status.committed else "refused"
    except (ValueError, TypeError, AttributeError, KeyError):
        if status.committed:
            raise
        return "refused"


def _outcomes(hosts_path, project, rows, verified_device_names, open_parent):
    observations = []
    status = _update_managed_hosts(hosts_path, project, rows, verified_device_names,
                                   observations, open_parent=open_parent)
    if status == "refused":
        observations = [
            (name, outcome, reason) if reason.startswith("existing_")
            else (name, "not_written", "replace_failed")
            for name, outcome, reason in observations
        ]
    return status, tuple(observations)


def update_managed_hosts_with_outcomes(hosts_path, *, project, rows, verified_device_names):
    """Arbitrary fixture paths continue to require an owned, private 0700 parent."""
    return _outcomes(hosts_path, project, rows, verified_device_names, _held_parent)


def update_managed_hosts(hosts_path, *, project, rows, verified_device_names):
    """Keep the existing status-only interface."""
    status, _ = update_managed_hosts_with_outcomes(
        hosts_path, project=project, rows=rows, verified_device_names=verified_device_names
    )
    return status


@contextmanager
def _held_native_hosts_parent(parent):
    """Hold the two literal root-owned Linux directories without following links."""
    if parent != Path("/etc") or sys.platform != "linux" or os.geteuid() != 0:
        raise ValueError("not a root Native hosts target")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    with ExitStack() as stack:
        parent_fd = None
        for part in ("/", "etc"):
            fd = os.open(part, flags) if parent_fd is None else os.open(part, flags, dir_fd=parent_fd)
            stack.callback(os.close, fd)
            info = os.fstat(fd)
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                raise ValueError("untrusted Native hosts parent")
            parent_fd = fd
        yield parent_fd


def update_native_hosts_with_outcomes(*, project, rows, verified_device_names):
    """Fixed target only; callers must first qualify management role and success."""
    return _outcomes(Path("/etc/hosts"), project, rows, verified_device_names,
                     _held_native_hosts_parent)
