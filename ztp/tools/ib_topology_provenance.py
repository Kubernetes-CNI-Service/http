"""Byte-bound IB CVT and validation-report provenance.

The CVT workbook, not a whole release ID, is the expected-topology authority.
These records attest local producer inputs; they do not authorize publishing.
"""

from __future__ import annotations

import hashlib
import csv
import json
import os
from pathlib import Path
import re
import stat
from contextlib import contextmanager
from typing import Mapping
from xml.etree import ElementTree as ET
import zipfile


_PRE_TEMPLATE_ROLES = frozenset({
    "p2p", "inventory", "port_map", "splitter", "converter", "topology_rules",
})
CVT_ROLES = _PRE_TEMPLATE_ROLES | {"cvt_template"}
# Legacy-only roles. Owner 2026-10-22: 02-devices_config.csv decides which P2P column names the devices,
# and converters before v3.1.6 recorded it as a seventh role. Owner 2026-11-27 (04 Q-115 (c)): the device
# list has little to do with the expected topology (ib.csv is the same file and is edited in the field), so
# - new CVTs record exactly CVT_ROLES; only renewal can carry forward an existing
#   legacy devices observation when there is no advisory. It never reattests the list;
# - a template-bound sidecar may still carry a `devices` entry; check its shape but never re-read
#   its bytes. The CVT and seven required roles stay byte-checked. Never infer a past template.
# - devices_changed_since_cvt() tells a caller that the list moved on, for a one-line note.
OPTIONAL_CVT_ROLES = frozenset({"devices"})
# http dev 2026-11-27 (Q-115 (c) detail, Codex LC316-066): the list picks the endpoint name column, so a new
# CVT keeps, beside its verified roles, an optional top-level "advisory" object: the list's path and
# sha256 at generation and the name-column key the converter chose. ADVISORY ONLY - never verified: reading
# checks its shape and never re-reads the list; it only lets the closed loop say that the list changed and
# which column the CVT still uses. "verified" is always false so the sidecar says so itself.
ADVISORY_KEYS = frozenset({"devices_path", "devices_sha256", "name_column", "verified"})
CVT_RECORD_KEYS = frozenset({"schema", "cvt", "cvt_sha256", "sources"})


def _cvt_role_set_ok(roles) -> bool:
    return CVT_ROLES <= set(roles) <= CVT_ROLES | OPTIONAL_CVT_ROLES
SHA256_RE = re.compile(r"[0-9a-f]{64}\Z")
REQUIRED_IB_REPORT_SHEETS = frozenset({"Summary", "Missing_Links", "Miswired_Links"})
BASE_IB_REPORT_SHEETS = frozenset({"Summary", "Miswired_Links"})
IB_VALIDATION_RULES_VERSION = "ib-validation-rules-v3.1.28-six-categories"
WORKBOOK_NS = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"
REL_NS = "{http://schemas.openxmlformats.org/officeDocument/2006/relationships}"
PKG_REL_NS = "{http://schemas.openxmlformats.org/package/2006/relationships}"
_GUID_COLON8_RE = re.compile(r"^[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){7}$")
_GUID_COLON4_RE = re.compile(r"^[0-9a-fA-F]{4}(?::[0-9a-fA-F]{4}){3}$")
_GUID_HEX_RE = re.compile(r"^(?:0[xX]([0-9a-fA-F]{1,16})|([0-9a-fA-F]{16}))$")
SIM_HOST_SOURCES = frozenset({"oem_lom_sim"})
_SIM_HOST_SOURCE_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*_sim$")


def _effective_allow_sim_sources(allow_sim_sources: bool | None = None) -> bool:
    if allow_sim_sources is not None:
        return bool(allow_sim_sources)
    return os.environ.get("HTTP_ALLOW_SIM_SOURCES") == "1"


def _is_sim_host_source(src: str) -> bool:
    s = str(src or "").strip().casefold()
    return bool(s and (s in SIM_HOST_SOURCES or s.endswith("_sim")))


def _is_valid_sim_host_source(src: str) -> bool:
    s = str(src or "").strip().casefold()
    return bool(s in SIM_HOST_SOURCES or _SIM_HOST_SOURCE_RE.fullmatch(s))


class ProvenanceError(ValueError):
    """A required IB source or its byte identity cannot be verified."""


def sidecar_path(artifact: Path) -> Path:
    return artifact.with_name(artifact.name + ".provenance.json")


def record_unknown_inventory(names, devices, project, inventory, expected_sha, *, frozen=False):
    """Report all unknowns. Only append comments to a selected project's own 01.

    Return the hash computed from the checked original bytes and our exact
    suffix, not a fresh digest that might bless someone else's edits.
    """
    from topology_rules import unknown_inventory_comments
    if not names:
        return expected_sha
    types = {}
    if devices and Path(devices).is_file():
        with Path(devices).open(encoding="utf-8-sig", newline="") as stream:
            reader = csv.DictReader(stream)
            fields = {s.strip().casefold(): s for s in reader.fieldnames or ()}
            for row in reader:
                host = (row.get(fields["hostname"]) or "").strip().casefold().rstrip(".") if "hostname" in fields else ""
                kind = (row.get(fields["type"]) or "").strip().casefold() if "type" in fields else ""
                if host and not host.startswith("#"):
                    for key in (host, host.split(".")[0]):
                        types.setdefault(key, set()).add(kind)
    comments = unknown_inventory_comments(names, types)
    for line in comments:
        print("WARNING:", line[2:])
    if project is None:  # An explicit standalone input is not an editable project rule.
        return expected_sha
    target = Path(project) / "p2p-rules" / "01-inventory.log"
    if target.resolve(strict=True) != target or Path(inventory).resolve(strict=True) != target:
        raise ProvenanceError("inventory suggestions require the selected project's ordinary 01")
    import fcntl
    with _bound_digest_originals(target) as (parent, source, initial):
        fcntl.flock(source, fcntl.LOCK_EX)
        held = os.fstat(source)
        if held.st_nlink != 1 or not stat.S_ISREG(held.st_mode) or not os.path.samestat(initial, held):
            raise ProvenanceError("not a single-link project inventory")
        with os.fdopen(os.dup(source), "rb") as inp:
            original = inp.read()
        if hashlib.sha256(original).hexdigest() != expected_sha:
            raise ProvenanceError("project inventory changed before hints; rerun conversion")
        existing = set(original.decode("utf-8-sig").splitlines())
        extra = [line.encode("utf-8") for line in comments if line not in existing]
        if not extra:
            return expected_sha
        if frozen:
            raise ProvenanceError("a frozen inventory revision would require additional hints; rerun load")
        eol = b"\r\n" if b"\r\n" in original else b"\n"
        suffix = (eol if original and not original.endswith((b"\r", b"\n")) else b"")
        suffix += eol.join(extra) + eol
        dest = os.open(target.name, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK,
                       dir_fd=parent)
        try:
            now = os.fstat(dest)
            if (not os.path.samestat(now, held) or now.st_nlink != 1
                    or (now.st_size, now.st_ctime_ns) != (held.st_size, held.st_ctime_ns)):
                raise ProvenanceError("inventory identity changed before adding suggestions")
            with os.fdopen(os.dup(dest), "ab") as out:
                out.write(suffix)
            os.fsync(dest)
        finally:
            os.close(dest)
    return hashlib.sha256(original + suffix).hexdigest()


@contextmanager
def _bound_parent(path: Path):
    directory = path.parent
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    directory_flag = getattr(os, "O_DIRECTORY", 0)
    if not nofollow or not directory_flag:
        raise ProvenanceError("IB provenance requires no-follow directory access")
    try:
        before = directory.lstat()
        if not stat.S_ISDIR(before.st_mode):
            raise ProvenanceError(f"source parent is not a directory: {directory}")
        parent_fd = os.open(directory, os.O_RDONLY | directory_flag | nofollow)
    except OSError as exc:
        raise ProvenanceError(f"source parent cannot be opened: {directory}: {exc}") from exc
    try:
        opened = os.fstat(parent_fd)
        if (before.st_dev, before.st_ino) != (opened.st_dev, opened.st_ino):
            raise ProvenanceError(f"source parent changed before access: {directory}")
        yield parent_fd
        after = directory.lstat()
        if not stat.S_ISDIR(after.st_mode) or (
            after.st_dev, after.st_ino
        ) != (opened.st_dev, opened.st_ino):
            raise ProvenanceError(f"source parent changed during access: {directory}")
    except OSError as exc:
        raise ProvenanceError(f"source parent access failed: {directory}: {exc}") from exc
    finally:
        os.close(parent_fd)


@contextmanager
def _bound_source_file(path, parent_fd):
    fd=os.open(path.name,os.O_RDONLY|os.O_NOFOLLOW,dir_fd=parent_fd)
    try:yield fd
    finally:os.close(fd)


@contextmanager
def _bound_digest_originals(path):
    with _bound_parent(path) as parent_fd:
        # Preserve the ordinary pre-open type check: opening a FIFO first
        # could block.
        before_name = os.stat(path.name, dir_fd=parent_fd, follow_symlinks=False)
        if not stat.S_ISREG(before_name.st_mode):
            raise ProvenanceError(f"source is not a regular file: {path}")
        with _bound_source_file(path, parent_fd) as source_fd:
            yield parent_fd, source_fd, before_name


def _regular_digest(path: Path) -> str:
    try:
        with _bound_digest_originals(path) as (parent_fd, source_fd, before_name):
            nofollow = getattr(os, "O_NOFOLLOW", 0)
            before_fd = os.fstat(source_fd)
            if (before_name.st_dev, before_name.st_ino) != (
                before_fd.st_dev, before_fd.st_ino
            ):
                raise ProvenanceError(f"source changed before read: {path}")
            digest = hashlib.sha256()
            while True:
                # Every invocation hashes the actual current bytes.
                chunk = os.read(source_fd,1024*1024)
                if not chunk:
                    break
                digest.update(chunk)
            after_fd = os.fstat(source_fd)
            after_name = os.stat(path.name, dir_fd=parent_fd, follow_symlinks=False)
            for after in (after_fd, after_name):
                if (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns,
                    after.st_ctime_ns) != (
                    before_fd.st_dev, before_fd.st_ino, before_fd.st_size,
                    before_fd.st_mtime_ns, before_fd.st_ctime_ns,
                ):
                    raise ProvenanceError(f"source changed during read: {path}")
            return digest.hexdigest()
    except OSError as exc:
        raise ProvenanceError(f"source cannot be read: {path}: {exc}") from exc


def _directory_digest(root: Path) -> str:
    digest = hashlib.sha256(b"ib-actual-directory-v1\0")
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    directory_flag = getattr(os, "O_DIRECTORY", 0)

    def visit(parent_fd: int, prefix: str) -> None:
        with os.scandir(parent_fd) as iterator:
            names = sorted(entry.name for entry in iterator)
        for name in names:
            metadata = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
            relative = f"{prefix}{name}".encode("utf-8")
            if stat.S_ISDIR(metadata.st_mode):
                child_fd = os.open(
                    name, os.O_RDONLY | directory_flag | nofollow,
                    dir_fd=parent_fd,
                )
                try:
                    opened = os.fstat(child_fd)
                    if (metadata.st_dev, metadata.st_ino) != (
                        opened.st_dev, opened.st_ino
                    ):
                        raise ProvenanceError("actual snapshot directory changed")
                    digest.update(b"d" + len(relative).to_bytes(4, "big") + relative)
                    visit(child_fd, f"{prefix}{name}/")
                    after = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
                    if (after.st_dev, after.st_ino) != (
                        opened.st_dev, opened.st_ino
                    ):
                        raise ProvenanceError("actual snapshot directory changed")
                finally:
                    os.close(child_fd)
            elif stat.S_ISREG(metadata.st_mode):
                file_fd = os.open(name, os.O_RDONLY | nofollow, dir_fd=parent_fd)
                try:
                    opened = os.fstat(file_fd)
                    if (metadata.st_dev, metadata.st_ino) != (
                        opened.st_dev, opened.st_ino
                    ):
                        raise ProvenanceError("actual snapshot file changed")
                    file_hash = hashlib.sha256()
                    while True:
                        chunk = os.read(file_fd, 1024 * 1024)
                        if not chunk:
                            break
                        file_hash.update(chunk)
                    after_fd = os.fstat(file_fd)
                    after_name = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
                    for after in (after_fd, after_name):
                        if (after.st_dev, after.st_ino, after.st_size,
                            after.st_mtime_ns, after.st_ctime_ns) != (
                            opened.st_dev, opened.st_ino, opened.st_size,
                            opened.st_mtime_ns, opened.st_ctime_ns,
                        ):
                            raise ProvenanceError("actual snapshot file changed")
                    digest.update(
                        b"f" + len(relative).to_bytes(4, "big") + relative
                        + file_hash.digest()
                    )
                finally:
                    os.close(file_fd)
            else:
                raise ProvenanceError("actual snapshot contains a symlink or special file")

    try:
        with _bound_parent(root) as parent_fd:
            before = os.stat(root.name, dir_fd=parent_fd, follow_symlinks=False)
            if not stat.S_ISDIR(before.st_mode):
                raise ProvenanceError("actual snapshot root is not a directory")
            root_fd = os.open(
                root.name, os.O_RDONLY | directory_flag | nofollow,
                dir_fd=parent_fd,
            )
            try:
                opened = os.fstat(root_fd)
                if (before.st_dev, before.st_ino) != (opened.st_dev, opened.st_ino):
                    raise ProvenanceError("actual snapshot root changed")
                visit(root_fd, "")
                after = os.stat(root.name, dir_fd=parent_fd, follow_symlinks=False)
                if (after.st_dev, after.st_ino) != (opened.st_dev, opened.st_ino):
                    raise ProvenanceError("actual snapshot root changed")
            finally:
                os.close(root_fd)
    except OSError as exc:
        raise ProvenanceError(f"actual snapshot directory cannot be read: {exc}") from exc
    return digest.hexdigest()


def _identity(path: Path, *, allow_directory: bool = False) -> dict[str, str]:
    try:
        lexical = Path(os.path.abspath(path.expanduser()))
        canonical = lexical.resolve(strict=True)
    except OSError as exc:
        raise ProvenanceError(f"source cannot be resolved: {path}: {exc}") from exc
    if canonical.is_dir():
        if not allow_directory:
            raise ProvenanceError(f"source is not a regular file: {path}")
        kind, digest = "directory", _directory_digest(canonical)
    else:
        kind, digest = "file", _regular_digest(canonical)
    try:
        if lexical.resolve(strict=True) != canonical:
            raise ProvenanceError(f"source path changed during read: {path}")
    except OSError as exc:
        raise ProvenanceError(f"source path changed during read: {path}: {exc}") from exc
    return {
        "path": str(lexical), "resolved_path": str(canonical),
        "kind": kind, "sha256": digest,
    }


def _same_file_identity(identity: object, label: str, *, allow_directory: bool = False) -> str:
    _check_identity_shape(identity, label, allow_directory=allow_directory)
    actual = _identity(Path(identity["path"]), allow_directory=allow_directory)
    if actual != identity:
        raise ProvenanceError(f"{label} source bytes changed")
    return identity["sha256"]


def _check_identity_shape(identity: object, label: str, *, allow_directory: bool = False) -> None:
    if not isinstance(identity, dict) or set(identity) != {"path", "resolved_path", "kind", "sha256"}:
        raise ProvenanceError(f"invalid {label} identity")
    path, expected = identity["path"], identity["sha256"]
    if not isinstance(path, str) or not Path(path).is_absolute():
        raise ProvenanceError(f"invalid {label} path")
    if not isinstance(identity["resolved_path"], str) or not Path(identity["resolved_path"]).is_absolute():
        raise ProvenanceError(f"invalid {label} resolved path")
    if not isinstance(expected, str) or not SHA256_RE.fullmatch(expected):
        raise ProvenanceError(f"invalid {label} digest")
    if identity["kind"] not in ({"file", "directory"} if allow_directory else {"file"}):
        raise ProvenanceError(f"invalid {label} source kind")


def _object_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ProvenanceError(f"duplicate provenance key: {key}")
        result[key] = value
    return result


def _load(path: Path) -> dict[str, object]:
    try:
        with _bound_parent(path) as parent_fd:
            before = os.stat(path.name, dir_fd=parent_fd, follow_symlinks=False)
            if not stat.S_ISREG(before.st_mode):
                raise ProvenanceError("provenance sidecar is not a regular file")
            source_fd = os.open(
                path.name, os.O_RDONLY | getattr(os, "O_NOFOLLOW"),
                dir_fd=parent_fd,
            )
            try:
                opened = os.fstat(source_fd)
                if (before.st_dev, before.st_ino) != (opened.st_dev, opened.st_ino):
                    raise ProvenanceError("provenance sidecar changed before read")
                raw = os.read(source_fd, 16385)
                after = os.fstat(source_fd)
                named = os.stat(path.name, dir_fd=parent_fd, follow_symlinks=False)
                for current in (after, named):
                    if (current.st_dev, current.st_ino, current.st_size,
                        current.st_mtime_ns, current.st_ctime_ns) != (
                        opened.st_dev, opened.st_ino, opened.st_size,
                        opened.st_mtime_ns, opened.st_ctime_ns,
                    ):
                        raise ProvenanceError("provenance sidecar changed during read")
            finally:
                os.close(source_fd)
        if len(raw) > 16384:
            raise ProvenanceError("provenance sidecar is too large")
        value = json.loads(raw, object_pairs_hook=_object_pairs)
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ProvenanceError(f"missing or invalid provenance sidecar: {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise ProvenanceError("provenance sidecar must be an object")
    return value


def set_publication_owner(fd, owner):
    """Set attributes on the temporary inode, never on the visible name."""
    uid, gid, mode = owner
    os.fchown(fd, uid, gid)
    os.fchmod(fd, mode)


def _publish(path: Path, value: dict[str, object], parent_fd: int, *, fresh=False, owner=None, on_published=None) -> None:
    data = (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    temporary = f".{path.name}.{os.urandom(16).hex()}.tmp"
    temporary_fd = os.open(
        temporary,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW"),
        0o600, dir_fd=parent_fd,
    )
    try:
        temporary_stat = os.fstat(temporary_fd)
        with os.fdopen(temporary_fd, "wb") as target:
            target.write(data)
            target.flush()
            if owner is not None:
                set_publication_owner(target.fileno(), owner)
            os.fsync(target.fileno())
        named_stat = os.stat(temporary, dir_fd=parent_fd, follow_symlinks=False)
        if (named_stat.st_dev, named_stat.st_ino) != (
            temporary_stat.st_dev, temporary_stat.st_ino
        ):
            raise ProvenanceError("provenance temporary file was replaced")
        # The caller holds this parent FD from before source attestation. Both
        # names stay bound to it even if the lexical parent becomes a new dir.
        try:
            os.stat(path.name, dir_fd=parent_fd, follow_symlinks=False)
        except FileNotFoundError:
            created = True
        else:
            created = False
            if fresh:
                raise ProvenanceError("page generation refuses an existing provenance entry")
        os.replace(
            temporary, path.name,
            src_dir_fd=parent_fd, dst_dir_fd=parent_fd,
        )
        try:
            if on_published is not None:
                on_published(temporary_stat)
            published = os.stat(path.name, dir_fd=parent_fd, follow_symlinks=False)
            if not os.path.samestat(published, temporary_stat):
                raise ProvenanceError("published provenance file was replaced")
            os.fsync(parent_fd)
        except BaseException:
            if created and os.path.samestat(temporary_stat, os.stat(
                    path.name, dir_fd=parent_fd, follow_symlinks=False)):
                os.unlink(path.name, dir_fd=parent_fd)
            raise
    finally:
        try:
            leftover = os.stat(temporary, dir_fd=parent_fd, follow_symlinks=False)
        except FileNotFoundError:
            leftover = None
        if leftover is not None and (leftover.st_dev, leftover.st_ino) == (
            temporary_stat.st_dev, temporary_stat.st_ino
        ):
            os.unlink(temporary, dir_fd=parent_fd)


def _col_ref_to_index(cell_ref: str) -> int:
    letters = "".join(ch for ch in cell_ref if ch.isalpha()).upper()
    idx = 0
    for ch in letters:
        idx = idx * 26 + (ord(ch) - ord("A") + 1)
    return max(0, idx - 1)


def _read_xlsx_sheet_rows_from_zip(archive: zipfile.ZipFile, target_sheet: str) -> list[tuple[str, ...]]:
    workbook = ET.fromstring(archive.read("xl/workbook.xml"))
    rid: str | None = None
    for sheet in workbook.findall(f"{WORKBOOK_NS}sheets/{WORKBOOK_NS}sheet"):
        if sheet.attrib.get("name", "") == target_sheet:
            rid = sheet.attrib.get(f"{REL_NS}id") or sheet.attrib.get("id")
            break
    if not rid:
        return []
    rels_root = ET.fromstring(archive.read("xl/_rels/workbook.xml.rels"))
    rel_target: str | None = None
    for rel in rels_root.findall(f"{PKG_REL_NS}Relationship"):
        if rel.attrib.get("Id") == rid:
            rel_target = rel.attrib.get("Target", "")
            break
    if not rel_target:
        return []
    member = rel_target.lstrip("/")
    if not member.startswith("xl/"):
        member = f"xl/{member}"
    if member not in archive.namelist():
        return []

    shared_strings: list[str] = []
    if "xl/sharedStrings.xml" in archive.namelist():
        sst = ET.fromstring(archive.read("xl/sharedStrings.xml"))
        for si in sst.findall(f"{WORKBOOK_NS}si"):
            parts = [t.text or "" for t in si.iter(f"{WORKBOOK_NS}t")]
            shared_strings.append("".join(parts))

    ws_root = ET.fromstring(archive.read(member))
    rows_out: list[tuple[str, ...]] = []
    for row_el in ws_root.findall(f".//{WORKBOOK_NS}sheetData/{WORKBOOK_NS}row"):
        row_cells: dict[int, str] = {}
        max_col = -1
        for c_el in row_el.findall(f"{WORKBOOK_NS}c"):
            c_idx = _col_ref_to_index(c_el.attrib.get("r", "")) if c_el.attrib.get("r") else (max_col + 1)
            max_col = max(max_col, c_idx)
            c_type = c_el.attrib.get("t", "")
            val_str = ""
            if c_type == "inlineStr":
                val_str = "".join(t.text or "" for t in c_el.iter(f"{WORKBOOK_NS}t"))
            else:
                v_el = c_el.find(f"{WORKBOOK_NS}v")
                raw_v = (v_el.text or "") if v_el is not None else ""
                if c_type == "s" and raw_v.isdigit() and int(raw_v) < len(shared_strings):
                    val_str = shared_strings[int(raw_v)]
                else:
                    val_str = raw_v
            row_cells[c_idx] = val_str.strip()
        if max_col >= 0:
            tup = tuple(row_cells.get(i, "") for i in range(max_col + 1))
            while tup and tup[-1] == "":
                tup = tup[:-1]
            if any(tup):
                rows_out.append(tup)
    return rows_out


def _check_report_sheets(report: Path, *, require_current: bool = False) -> None:
    try:
        with _bound_parent(report) as parent_fd:
            before = os.stat(report.name, dir_fd=parent_fd, follow_symlinks=False)
            if not stat.S_ISREG(before.st_mode):
                raise ProvenanceError("IB report is not a regular file")
            report_fd = os.open(
                report.name, os.O_RDONLY | getattr(os, "O_NOFOLLOW"),
                dir_fd=parent_fd,
            )
            with os.fdopen(report_fd, "rb") as report_stream:
                opened = os.fstat(report_stream.fileno())
                if (before.st_dev, before.st_ino) != (opened.st_dev, opened.st_ino):
                    raise ProvenanceError("IB report changed before sheet read")
                with zipfile.ZipFile(report_stream) as archive:
                    if archive.testzip() is not None:
                        raise ProvenanceError("IB report contains a corrupt ZIP member")
                    workbook = ET.fromstring(archive.read("xl/workbook.xml"))
                    sheet_names = [
                        sheet.attrib.get("name", "")
                        for sheet in workbook.findall(f"{WORKBOOK_NS}sheets/{WORKBOOK_NS}sheet")
                    ]
                    for name in ("Loose_Matching_Links", "Unconfirmed_Links"):
                        if name in sheet_names:
                            rows = _read_xlsx_sheet_rows_from_zip(archive, name)
                            if not rows or not any(str(c).strip() for c in rows[0]):
                                raise ProvenanceError(f"IB report {name} sheet is missing its header row")
                after_fd = os.fstat(report_stream.fileno())
                after_name = os.stat(report.name, dir_fd=parent_fd, follow_symlinks=False)
                for current in (after_fd, after_name):
                    if (current.st_dev, current.st_ino, current.st_size,
                        current.st_mtime_ns, current.st_ctime_ns) != (
                        opened.st_dev, opened.st_ino, opened.st_size,
                        opened.st_mtime_ns, opened.st_ctime_ns,
                    ):
                        raise ProvenanceError("IB report changed during sheet read")
    except (OSError, KeyError, zipfile.BadZipFile, ET.ParseError) as exc:
        raise ProvenanceError(f"invalid IB report workbook: {exc}") from exc
    if len(sheet_names) != len(set(sheet_names)):
        raise ProvenanceError("IB report has duplicate worksheet names")
    sheet_set = set(sheet_names)
    missing_base = BASE_IB_REPORT_SHEETS - sheet_set
    if missing_base:
        raise ProvenanceError(f"IB report is missing required sheets: {sorted(missing_base)}")
    if "Down_Links" not in sheet_set and "Missing_Links" not in sheet_set:
        raise ProvenanceError("IB report is missing required sheets: ['Down_Links'] (or legacy ['Missing_Links'])")
    if "Down_Links" in sheet_set and "Missing_Links" in sheet_set:
        raise ProvenanceError("IB report must not contain both Down_Links and Missing_Links")
    if "Down_Links" in sheet_set:
        if "Loose_Matching_Links" not in sheet_set:
            raise ProvenanceError("IB report with Down_Links is missing required sheet: ['Loose_Matching_Links']")
    if require_current:
        missing = {"Matching_Links", "Down_Links", "Unconfirmed_Links", "Undefined_Links"} - sheet_set
        if missing:
            raise ProvenanceError(f"IB report is missing current validation sheets: {sorted(missing)}")


def capture_sources(sources: Mapping[str, Path]) -> dict[str, dict[str, str]]:
    if set(sources) != CVT_ROLES:
        raise ProvenanceError("CVT provenance requires seven named source roles including cvt_template (devices is not recorded)")
    return {role: _identity(Path(sources[role])) for role in sorted(sources)}


def devices_advisory(devices: Path, name_column: str) -> dict[str, object]:
    """The advisory (never verified) record of the device list a CVT was generated with."""
    return _check_advisory({
        "devices_path": os.path.abspath(Path(devices).expanduser()),
        "devices_sha256": _identity(Path(devices))["sha256"],
        "name_column": name_column, "verified": False,
    })


def _check_advisory(advisory: object) -> dict[str, object]:
    if not isinstance(advisory, dict) or set(advisory) != ADVISORY_KEYS:
        raise ProvenanceError("invalid CVT advisory fields")
    path, digest, column = advisory["devices_path"], advisory["devices_sha256"], advisory["name_column"]
    if not isinstance(path, str) or not Path(path).is_absolute():
        raise ProvenanceError("invalid CVT advisory devices path")
    if not isinstance(digest, str) or not SHA256_RE.fullmatch(digest):
        raise ProvenanceError("invalid CVT advisory devices digest")
    if not isinstance(column, str) or len(column) > 256:
        raise ProvenanceError("invalid CVT advisory name column")
    if advisory["verified"] is not False:
        raise ProvenanceError("CVT advisory fields are never verified")
    return advisory


def write_cvt_provenance(
    cvt: Path, sources: Mapping[str, Path],
    *, expected_sources: Mapping[str, dict[str, str]] | None = None,
    advisory: Mapping[str, object] | None = None,
    expected_cvt: Mapping[str, str] | None = None,
    fresh: bool = False,
    owner=None,
    on_published=None,
) -> dict[str, object]:
    return _write_cvt(cvt, sources, expected_sources, advisory, expected_cvt, None,
                      fresh=fresh, owner=owner, on_published=on_published)


def renew_cvt_provenance(cvt, sources, expected_sources, previous, changed):
    # Only an actual, still-current sidecar can carry this read-only advisory
    # forward. Never ask the converter or the live list to recreate its value.
    recorded, drift = cvt_renewal_inputs(cvt)
    if not drift or (recorded, drift) != (previous, changed):
        raise ProvenanceError("验证期间原 CVT 或来源记录已变化")
    legacy = recorded["sources"].get("devices") if "advisory" not in recorded else None
    return _write_cvt(cvt, sources, expected_sources, recorded.get("advisory"), recorded["cvt"], legacy)


def _write_cvt(cvt, sources, expected_sources, advisory, expected_cvt, legacy, *, fresh=False, owner=None,
               on_published=None):
    with _bound_parent(cvt) as parent_fd:
        captured = capture_sources(sources)
        if expected_sources is not None and captured != expected_sources:
            raise ProvenanceError("CVT sources changed during conversion")
        cvt_identity = _identity(cvt)
        if expected_cvt is not None and cvt_identity != expected_cvt:
            raise ProvenanceError("CVT changed before renewal")
        record: dict[str, object] = {
            "schema": "ib-cvt-provenance-v1",
            "cvt": cvt_identity,
            "sources": captured,
        }
        record["cvt_sha256"] = record["cvt"]["sha256"]
        if advisory is not None:
            record["advisory"] = _check_advisory(dict(advisory))
        if legacy is not None:
            captured["devices"] = legacy  # shape already checked, never re-hash the devices file
        options = {"fresh": True} if fresh else {}
        if owner is not None:
            options["owner"] = owner
        if on_published is not None:
            options["on_published"] = on_published
        _publish(sidecar_path(cvt), record, parent_fd, **options)
        return record


def cvt_regeneration_source(role, old):
    """Only the exact in-place ZTP-MOVE path can transition; never search by basename."""
    path = Path(old["path"])
    installed = Path(__file__).resolve().parent
    previous = installed.parent / "config" / "topology_rules.py"
    if (role == "topology_rules" and path == previous and old["resolved_path"] == str(previous)
            and not os.path.lexists(previous)):
        target = installed / "topology_rules.py"
        if target.resolve(strict=True) == target:
            return target
    return path


def _load_cvt_record(cvt: Path, *, page=False):
    record = _load(sidecar_path(cvt))
    if set(record) - {"advisory"} != CVT_RECORD_KEYS or record["schema"] != "ib-cvt-provenance-v1":
        raise ProvenanceError("invalid CVT provenance schema")
    if "advisory" in record:
        _check_advisory(record["advisory"])   # advisory only: shape checked, the list is never re-read
    identity = record["cvt"]
    if page:
        _check_identity_shape(identity, "CVT")
        if (identity["path"] != str(cvt) or identity["resolved_path"] != str(cvt)
                or cvt.resolve(strict=True) != cvt or _identity(cvt) != identity):
            raise ProvenanceError("CVT provenance does not match the project's published CVT")
    else:
        if _same_file_identity(identity, "CVT") != record["cvt_sha256"]:
            raise ProvenanceError("CVT summary digest differs from source identity")
        if _identity(cvt)["resolved_path"] != identity["resolved_path"]:
            raise ProvenanceError("CVT provenance belongs to another path")
    if page and identity["sha256"] != record["cvt_sha256"]:
        raise ProvenanceError("CVT summary digest differs from source identity")
    sources = record["sources"]
    if isinstance(sources, dict) and set(sources) - OPTIONAL_CVT_ROLES == _PRE_TEMPLATE_ROLES:
        if "devices" in sources:
            _check_identity_shape(sources["devices"], "devices")
        raise ProvenanceError("旧 CVT 未记录所选项目的模板来源，使用前请重新 load")
    if not isinstance(sources, dict) or not _cvt_role_set_ok(sources):
        raise ProvenanceError("invalid CVT source roles")
    return record


def page_cvt_inputs_changed(cvt: Path, project: Path, book: Path, root: Path) -> bool:
    """Only the page may rebuild a changed P2P/template; never read a path chosen by a receipt."""
    record = _load_cvt_record(cvt, page=True)
    runtime = root / "ztp/config/nvos/template/P2P"
    tools = root / "ztp/tools"
    inputs = {
        "p2p": (book, (project / "p2p.xlsx", runtime / "p2p.xlsx", book)),
        "converter": (runtime / "p2p-to-validation.py", (runtime / "p2p-to-validation.py",)),
        "topology_rules": (tools / "topology_rules.py", (tools / "topology_rules.py",)),
    }
    for role, name in (("inventory", "01-inventory.log"), ("port_map", "02-port-mapping.log"),
                       ("splitter", "03-splitter.log"), ("cvt_template", "cvt-template.xlsx")):
        path = project / "p2p-rules" / name
        inputs[role] = (path, (path, runtime / name))

    changed = False
    previous_rules = root / "ztp/config/topology_rules.py"
    for role, old in record["sources"].items():
        _check_identity_shape(old, role)
        if role in OPTIONAL_CVT_ROLES:  # advisory only
            continue
        current, aliases = inputs[role]
        if (role == "topology_rules" and old["path"] == old["resolved_path"] == str(previous_rules)
                and not os.path.lexists(previous_rules)):
            changed = True  # exact supported ZTP-MOVE transition
        else:
            alias = Path(old["path"])
            if alias not in aliases or old["resolved_path"] != str(current) or alias.resolve(strict=True) != current:
                raise ProvenanceError(f"{role} source is not bound to the selected project's inputs")
        if current.resolve(strict=True) != current:
            raise ProvenanceError(f"{role} bound source path changed")
        if _identity(current)["sha256"] != old["sha256"]:
            changed = True
    return changed


def _read_cvt(cvt: Path, *, for_renewal=False):
    record = _load_cvt_record(cvt)
    sources = record["sources"]
    changed = []
    for role in sorted(sources):
        if role in OPTIONAL_CVT_ROLES:
            _check_identity_shape(sources[role], role)   # legacy entry: shape only, bytes never re-read
        elif for_renewal and role in {"inventory", "port_map", "splitter", "converter", "topology_rules"}:
            old = sources[role]
            _check_identity_shape(old, role)
            source = cvt_regeneration_source(role, old)
            actual = _identity(source)
            if actual["resolved_path"] != old["resolved_path"] and source == Path(old["path"]):
                raise ProvenanceError(f"{role} source path changed")
            if actual != old:
                changed.append(role)
        else:
            _same_file_identity(sources[role], role)
    return record, changed


def read_cvt_provenance(cvt: Path) -> dict[str, object]:
    return _read_cvt(cvt)[0]


def cvt_renewal_inputs(cvt: Path):
    """An inspected stale record, never an analyzer acceptance or renewal decision."""
    return _read_cvt(cvt, for_renewal=True)


def devices_changed_since_cvt(record: Mapping[str, object]) -> bool:
    """True when a CVT record names 02-devices_config.csv (the advisory fields, or a legacy source role)
    and the file at that path now has other bytes or cannot be read. Informational only (owner
    2026-11-27, 04 Q-115 (c)): the CVT stays valid and keeps the name column chosen when it was generated."""
    advisory = record.get("advisory")
    sources = record.get("sources")
    legacy = sources.get("devices") if isinstance(sources, dict) else None
    if isinstance(advisory, dict):
        path, recorded = advisory.get("devices_path"), advisory.get("devices_sha256")
    elif isinstance(legacy, dict):
        path, recorded = legacy.get("path"), legacy.get("sha256")
    else:
        return False
    try:
        return _identity(Path(path))["sha256"] != recorded
    except (ProvenanceError, KeyError, TypeError, OSError):
        return True


def recorded_name_column(record: Mapping[str, object]) -> str | None:
    """The name-column key the converter chose ("" = the column next to the port), from the advisory
    fields; None when the CVT does not say (made before v3.1.6, or without a device list)."""
    advisory = record.get("advisory")
    column = advisory.get("name_column") if isinstance(advisory, dict) else None
    return column if isinstance(column, str) else None


def _normalize_guid_digest_token(raw_guid: object) -> str | None:
    text = str(raw_guid or "").strip()
    if not text or text.casefold() in {"na", "n/a", "none", "null", "-"}:
        return None
    if _GUID_COLON8_RE.fullmatch(text) or _GUID_COLON4_RE.fullmatch(text):
        hex_part = text.replace(":", "").lower()
    else:
        m = _GUID_HEX_RE.fullmatch(text)
        if m is None:
            return f"invalid:{text}"
        hex_part = (m.group(1) or m.group(2) or "").lower().zfill(16)
    if int(hex_part, 16) == 0:
        return "invalid:zero"
    return f"0x{hex_part}"


def _read_regular_bytes_bound(path: Path) -> bytes:
    try:
        with _bound_digest_originals(path) as (parent_fd, source_fd, before_name):
            before_fd = os.fstat(source_fd)
            if (before_name.st_dev, before_name.st_ino) != (before_fd.st_dev, before_fd.st_ino):
                raise ProvenanceError(f"source changed before read: {path}")
            chunks: list[bytes] = []
            while True:
                chunk = os.read(source_fd, 1024 * 1024)
                if not chunk:
                    break
                chunks.append(chunk)
            after_fd = os.fstat(source_fd)
            after_name = os.stat(path.name, dir_fd=parent_fd, follow_symlinks=False)
            for after in (after_fd, after_name):
                if (
                    after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns
                ) != (
                    before_fd.st_dev, before_fd.st_ino, before_fd.st_size, before_fd.st_mtime_ns, before_fd.st_ctime_ns
                ):
                    raise ProvenanceError(f"source changed during read: {path}")
            return b"".join(chunks)
    except OSError as exc:
        raise ProvenanceError(f"source cannot be read: {path}: {exc}") from exc


def resolve_project_host_interfaces_path(
    cvt: Path | None = None,
    *,
    explicit: Path | None = None,
    cvt_record: Mapping[str, object] | None = None,
) -> Path | None:
    if explicit is not None:
        return Path(os.path.abspath(Path(explicit).expanduser()))
    if cvt is not None:
        try:
            cvt_res = Path(cvt).expanduser().resolve()
            if cvt_res.parent.name.casefold() in {"99-output-p2p", "output-p2p"}:
                return cvt_res.parent.parent / "04-host-interfaces.csv"
        except OSError:
            pass
    if isinstance(cvt_record, Mapping):
        sources = cvt_record.get("sources")
        if isinstance(sources, Mapping):
            inv = sources.get("inventory")
            if isinstance(inv, Mapping) and isinstance(inv.get("resolved_path"), str):
                inv_p = Path(inv["resolved_path"])
                if inv_p.parent.name == "p2p-rules":
                    return inv_p.parent.parent / "04-host-interfaces.csv"
    return None


def capture_host_interfaces_guid_summary(
    cvt: Path | None = None,
    *,
    host_interfaces: Path | None = None,
    cvt_record: Mapping[str, object] | None = None,
    allow_sim_sources: bool | None = None,
) -> dict[str, object] | None:
    eff_sim = _effective_allow_sim_sources(allow_sim_sources)
    cand = resolve_project_host_interfaces_path(cvt, explicit=host_interfaces, cvt_record=cvt_record)
    if cand is None or not os.path.lexists(cand):
        return None
    try:
        lexical = Path(os.path.abspath(cand.expanduser()))
        if lexical.is_symlink():
            raise ProvenanceError(f"04-host-interfaces.csv must not be a symlink: {lexical}")
        canonical = lexical.resolve(strict=True)
    except OSError as exc:
        raise ProvenanceError(f"04-host-interfaces.csv cannot be resolved: {cand}: {exc}") from exc
    raw_bytes = _read_regular_bytes_bound(canonical)
    try:
        text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ProvenanceError(f"04-host-interfaces.csv is not valid UTF-8: {cand}: {exc}") from exc

    active_lines = [
        ln for ln in text.splitlines()
        if ln.strip() and not ln.lstrip().startswith("#")
    ]
    has_guid_col = False
    guid_entries: list[tuple[str, str, str, str]] = []
    if active_lines:
        reader = csv.reader(active_lines)
        header_raw = next(reader, [])
        headers_cf = [str(c or "").strip().casefold() for c in header_raw]
        host_idx = headers_cf.index("hostname") if "hostname" in headers_cf else -1
        iface_idx = headers_cf.index("interface") if "interface" in headers_cf else -1
        src_idx = headers_cf.index("source") if "source" in headers_cf else -1
        guid_idx = headers_cf.index("guid") if "guid" in headers_cf else -1
        has_guid_col = guid_idx >= 0
        if has_guid_col and host_idx >= 0 and iface_idx >= 0:
            for row in reader:
                h_val = row[host_idx].strip().rstrip(".").casefold() if host_idx < len(row) else ""
                i_val = row[iface_idx].strip().casefold() if iface_idx < len(row) else ""
                s_val = row[src_idx].strip().casefold() if (src_idx >= 0 and src_idx < len(row)) else ""
                if src_idx >= 0:
                    if _is_sim_host_source(s_val):
                        if not eff_sim or not _is_valid_sim_host_source(s_val):
                            continue
                    elif not s_val:
                        continue
                g_raw = row[guid_idx] if guid_idx < len(row) else ""
                g_tok = _normalize_guid_digest_token(g_raw)
                if g_tok is not None:
                    guid_entries.append((h_val, i_val, s_val, g_tok))

    guid_entries.sort()
    h = hashlib.sha256(b"ib-host-interfaces-guid-v1\0")
    h.update(b"1\0" if has_guid_col else b"0\0")
    h.update(b"sim=1\0" if eff_sim else b"sim=0\0")
    for h_val, i_val, s_val, g_tok in guid_entries:
        rec_bytes = f"{h_val}\t{i_val}\t{s_val}\t{g_tok}\n".encode("utf-8")
        h.update(len(rec_bytes).to_bytes(4, "big") + rec_bytes)

    return {
        "path": str(lexical),
        "resolved_path": str(canonical),
        "has_guid_column": has_guid_col,
        "guid_count": len(guid_entries),
        "guid_sha256": h.hexdigest(),
    }


def _check_host_guid_summary_shape(summary: object) -> None:
    expected_keys = {"path", "resolved_path", "has_guid_column", "guid_count", "guid_sha256"}
    if not isinstance(summary, dict) or set(summary) != expected_keys:
        raise ProvenanceError("invalid host_interfaces_guid summary")
    if not isinstance(summary["path"], str) or not Path(summary["path"]).is_absolute():
        raise ProvenanceError("invalid host_interfaces_guid path")
    if not isinstance(summary["resolved_path"], str) or not Path(summary["resolved_path"]).is_absolute():
        raise ProvenanceError("invalid host_interfaces_guid resolved_path")
    if not isinstance(summary["has_guid_column"], bool):
        raise ProvenanceError("invalid host_interfaces_guid has_guid_column")
    if type(summary["guid_count"]) is not int or summary["guid_count"] < 0:
        raise ProvenanceError("invalid host_interfaces_guid guid_count")
    if not isinstance(summary["guid_sha256"], str) or not SHA256_RE.fullmatch(summary["guid_sha256"]):
        raise ProvenanceError("invalid host_interfaces_guid digest")


def compute_report_sources_sha256(
    *,
    expected_topology_sha256: str,
    cvt_provenance_sha256: str,
    actual_sha256: str,
    profile_sha256: str,
    validation_rules_version: str = IB_VALIDATION_RULES_VERSION,
    host_guid_sha256: str | None = None,
    allow_sim_sources: bool = False,
) -> str:
    payload = "|".join((
        "ib-report-sources-v3",
        expected_topology_sha256,
        cvt_provenance_sha256,
        actual_sha256,
        profile_sha256,
        validation_rules_version,
        host_guid_sha256 or "absent",
        "allow_sim=1" if allow_sim_sources else "allow_sim=0",
    ))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def capture_report_inputs(
    actual: Path,
    profile: Path,
    *,
    cvt: Path | None = None,
    host_interfaces: Path | None = None,
    allow_sim_sources: bool | None = None,
) -> dict[str, dict[str, object]]:
    eff_sim = _effective_allow_sim_sources(allow_sim_sources)
    captured: dict[str, dict[str, object]] = {
        "actual": _identity(actual, allow_directory=True),
        "profile": _identity(profile),
    }
    if cvt is not None or host_interfaces is not None:
        host_guid = capture_host_interfaces_guid_summary(
            cvt, host_interfaces=host_interfaces, allow_sim_sources=eff_sim
        )
        if host_guid is not None:
            captured["host_interfaces_guid"] = host_guid
    return captured


def write_report_provenance(
    report: Path, cvt: Path, actual: Path, profile: Path,
    *, expected_inputs: Mapping[str, dict[str, object]] | None = None,
    host_interfaces: Path | None = None,
    allow_sim_sources: bool | None = None,
) -> dict[str, object]:
    eff_sim = _effective_allow_sim_sources(allow_sim_sources)
    with _bound_parent(report) as parent_fd:
        cvt_record = read_cvt_provenance(cvt)
        _check_report_sheets(report, require_current=True)
        inputs = capture_report_inputs(actual, profile)
        host_guid = capture_host_interfaces_guid_summary(
            cvt,
            host_interfaces=host_interfaces,
            cvt_record=cvt_record,
            allow_sim_sources=eff_sim,
        )
        if expected_inputs is not None:
            if inputs["actual"] != expected_inputs.get("actual") or inputs["profile"] != expected_inputs.get("profile"):
                raise ProvenanceError("IB report inputs changed during validation")
            if "host_interfaces_guid" in expected_inputs and host_guid != expected_inputs.get("host_interfaces_guid"):
                raise ProvenanceError("IB report host_interfaces guid changed during validation")
        cvt_prov_sha = _regular_digest(sidecar_path(cvt))
        sources_sha = compute_report_sources_sha256(
            expected_topology_sha256=str(cvt_record["cvt"]["sha256"]),
            cvt_provenance_sha256=cvt_prov_sha,
            actual_sha256=str(inputs["actual"]["sha256"]),
            profile_sha256=str(inputs["profile"]["sha256"]),
            validation_rules_version=IB_VALIDATION_RULES_VERSION,
            host_guid_sha256=str(host_guid["guid_sha256"]) if host_guid is not None else None,
            allow_sim_sources=eff_sim,
        )
        record: dict[str, object] = {
            "schema": "ib-report-provenance-v1",
            "report": _identity(report),
            "cvt": cvt_record["cvt"],
            "expected_topology_sha256": cvt_record["cvt"]["sha256"],
            "cvt_provenance_sha256": cvt_prov_sha,
            "actual": inputs["actual"],
            "profile": inputs["profile"],
            "validation_rules_version": IB_VALIDATION_RULES_VERSION,
            "allow_sim_sources": eff_sim,
            "sources_sha256": sources_sha,
        }
        if host_guid is not None:
            record["host_interfaces_guid"] = host_guid
        _publish(sidecar_path(report), record, parent_fd)
        return record


def read_report_provenance(
    report: Path,
    *,
    host_interfaces: Path | None = None,
    allow_sim_sources: bool | None = None,
) -> dict[str, object]:
    eff_sim = _effective_allow_sim_sources(allow_sim_sources)
    record = _load(sidecar_path(report))
    required = {
        "schema", "report", "cvt", "expected_topology_sha256",
        "cvt_provenance_sha256", "actual", "profile",
        "validation_rules_version", "sources_sha256",
    }
    optional = {"host_interfaces_guid", "allow_sim_sources"}
    if not (required <= set(record) <= (required | optional)) or record["schema"] != "ib-report-provenance-v1":
        raise ProvenanceError("invalid IB report provenance schema")
    if record.get("validation_rules_version") != IB_VALIDATION_RULES_VERSION:
        raise ProvenanceError("IB report validation_rules_version changed; rerun validation")
    rec_sim = record.get("allow_sim_sources", False)
    if type(rec_sim) is not bool:
        raise ProvenanceError("invalid IB report allow_sim_sources")
    if rec_sim != eff_sim:
        raise ProvenanceError(
            f"IB report allow_sim_sources mode changed (recorded={rec_sim}, current={eff_sim}); rerun validation"
        )
    if not isinstance(record.get("sources_sha256"), str) or not SHA256_RE.fullmatch(record["sources_sha256"]):
        raise ProvenanceError("invalid IB report sources_sha256")
    recorded_host_guid = record.get("host_interfaces_guid")
    if recorded_host_guid is not None:
        _check_host_guid_summary_shape(recorded_host_guid)
    _same_file_identity(record["report"], "report")
    _check_report_sheets(report, require_current=True)
    if _identity(report)["resolved_path"] != record["report"]["resolved_path"]:
        raise ProvenanceError("report provenance belongs to another path")
    cvt_identity = record["cvt"]
    cvt_digest = _same_file_identity(cvt_identity, "CVT")
    if record["expected_topology_sha256"] != cvt_digest:
        raise ProvenanceError("expected topology digest does not match CVT bytes")
    cvt_path = Path(cvt_identity["path"])
    cvt_record = read_cvt_provenance(cvt_path)
    if cvt_record["cvt"] != cvt_identity:
        raise ProvenanceError("report CVT identity does not match producer")
    cvt_prov_sha = _regular_digest(sidecar_path(cvt_path))
    if cvt_prov_sha != record["cvt_provenance_sha256"]:
        raise ProvenanceError("CVT provenance changed after report")
    actual_sha = _same_file_identity(record["actual"], "actual", allow_directory=True)
    profile_sha = _same_file_identity(record["profile"], "profile")

    eff_hi = host_interfaces
    if eff_hi is None and isinstance(recorded_host_guid, dict):
        eff_hi = Path(str(recorded_host_guid["path"]))
    live_host_guid = capture_host_interfaces_guid_summary(
        cvt_path,
        host_interfaces=eff_hi,
        cvt_record=cvt_record,
        allow_sim_sources=eff_sim,
    )
    if live_host_guid != recorded_host_guid:
        raise ProvenanceError("04-host-interfaces.csv guid digest changed since IB report")

    expected_sources_sha = compute_report_sources_sha256(
        expected_topology_sha256=cvt_digest,
        cvt_provenance_sha256=cvt_prov_sha,
        actual_sha256=actual_sha,
        profile_sha256=profile_sha,
        validation_rules_version=IB_VALIDATION_RULES_VERSION,
        host_guid_sha256=str(live_host_guid["guid_sha256"]) if live_host_guid is not None else None,
        allow_sim_sources=eff_sim,
    )
    if record["sources_sha256"] != expected_sources_sha:
        raise ProvenanceError("IB report sources_sha256 mismatch")
    return record
