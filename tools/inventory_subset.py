"""Inventory consistency: is a network CSV the same as 02-devices_config.csv, or a subset of it (R-016; M4).

compare(subset_path, master_path) returns one Mismatch per difference, in the order of the subset file;
an empty list means consistent.  The rule is the owner's (需求文档 R-016, owner 2026-11-05, Codex RV31-16):
- the header (column names) is the same and has the hostname and type columns; otherwise one HEADER
  record and nothing else is compared;
- every subset row has a master row with the same host name (found by trimmed, casefolded name), and
  every column is equal; the host-name column itself is then compared as written, so a case change is
  reported;
- the only allowed difference: type eth_jump in the subset where the master has an Ethernet type
  (eth, eth_spx; not air; P3b point 10, the same set as setup's _ETH_TYPES);
- cells are compared after trimming surrounding blanks only; eth0_mac and eth1_mac are compared after
  tools/device_identity.normalize_mac (an unrecognised MAC is a difference); other MAC-like columns
  such as bond_mac are compared as text;
- extra master rows are fine; a subset that is a link to the master passes because both are read.

Columns are compared by position (the template repeats netmask, vlan_id, svi_ip, ...); a repeated name
carries its occurrence, e.g. netmask#2.  Files are read as utf-8-sig and whole-blank rows are skipped;
line numbers are those of the subset file.

Library module: only a callee.  It reads the two files and returns records; the caller prints them and
exits 2 (bringup P1, initial-setup, upgrade v2, ufm-setup-upgrade).  Import it as tools.inventory_subset
with the repository root on sys.path.
"""
from __future__ import annotations

import csv
import sys
from collections import defaultdict
from types import SimpleNamespace
from dataclasses import dataclass
from pathlib import Path
from typing import Union

try:
    from tools.device_identity import normalize_mac, SPX_TYPES
    from tools.devices_csv import REGISTERED_EXTENSION_COLUMNS
except ModuleNotFoundError:
    from device_identity import normalize_mac, SPX_TYPES  # type: ignore[no-redef]
    from devices_csv import REGISTERED_EXTENSION_COLUMNS  # type: ignore[no-redef]

ETHERNET_TYPES = frozenset({"eth", "eth_spx"})
JUMP_TYPE = "eth_jump"
MAC_COLUMNS = frozenset({"eth0_mac", "eth1_mac"})
HEADER, NOT_IN_MASTER, DUPLICATE, VALUE, TYPE_NOT_ALLOWED = (
    "header", "not-in-master", "duplicate", "value", "type-not-allowed")


@dataclass(frozen=True)
class Mismatch:
    """One difference.  Row-level kinds (NOT_IN_MASTER, DUPLICATE) name the hostname column; HEADER gives
    both headers joined by commas and no host name, and names the missing columns when the headers are
    the same but lack hostname or type."""
    line: int
    hostname: str
    column: str
    subset_value: str
    master_value: str
    kind: str


def _rows(path: Union[str, Path]) -> list[tuple[int, list[str]]]:
    rows = []
    with open(path, encoding="utf-8-sig", newline="") as handle:
        reader = csv.reader(handle)
        for row in reader:
            cells = [cell.strip() for cell in row]
            if any(cells):
                rows.append((reader.line_num, cells))
    return rows


def compare(subset_path: Union[str, Path], master_path: Union[str, Path]) -> list[Mismatch]:
    subset, master = _rows(subset_path), _rows(master_path)
    header = subset[0][1] if subset else []
    master_header = master[0][1] if master else []
    if header != master_header:
        return [Mismatch(subset[0][0] if subset else 1, "", "", ",".join(header), ",".join(master_header), HEADER)]
    # The same header without the host-name or type column (two empty files included) is a header
    # problem too: one HEADER record naming the missing columns, never a bare exception (review A4).
    missing = [name for name in ("hostname", "type") if name not in header]
    if missing:
        return [Mismatch(subset[0][0] if subset else 1, "", ",".join(missing), ",".join(header),
                         ",".join(master_header), HEADER)]

    columns, seen_names = [], {}
    for name in header:
        seen_names[name] = seen_names.get(name, 0) + 1
        columns.append(name if seen_names[name] == 1 else f"{name}#{seen_names[name]}")
    host, kind = header.index("hostname"), header.index("type")
    by_host: dict[str, list[str]] = {}
    for _, cells in master[1:]:
        by_host.setdefault(cells[host].casefold(), cells)

    records, seen_hosts = [], set()
    for line, cells in subset[1:]:
        name = cells[host]
        if name.casefold() in seen_hosts:
            records.append(Mismatch(line, name, columns[host], name, "", DUPLICATE))
            continue
        seen_hosts.add(name.casefold())
        other = by_host.get(name.casefold())
        if other is None:
            records.append(Mismatch(line, name, columns[host], name, "", NOT_IN_MASTER))
            continue
        width = max(len(cells), len(other))
        cells, other = cells + [""] * (width - len(cells)), other + [""] * (width - len(other))
        for index, (mine, theirs) in enumerate(zip(cells, other)):
            if mine == theirs:
                continue
            column = columns[index] if index < len(columns) else f"#{index + 1}"
            found = VALUE
            if index == kind and mine == JUMP_TYPE:
                if theirs in ETHERNET_TYPES | SPX_TYPES:  # pre-split manual IB/NVL jump selections
                    continue
                found = TYPE_NOT_ALLOWED
            elif index < len(header) and header[index] in MAC_COLUMNS:
                try:
                    if normalize_mac(mine) == normalize_mac(theirs):
                        continue
                except ValueError:
                    pass   # an unrecognised MAC is a difference
            elif index < len(header) and header[index].casefold() in REGISTERED_EXTENSION_COLUMNS:
                ext_spec = REGISTERED_EXTENSION_COLUMNS[header[index].casefold()]
                row_dtype = other[kind].casefold() if kind < len(other) else ""
                try:
                    if ext_spec.normalizer(mine, row_dtype) == ext_spec.normalizer(theirs, row_dtype):
                        continue
                except ValueError:
                    pass
            records.append(Mismatch(line, name, column, mine, theirs, found))
    return records


# Classification is shared by load, offline inventory maintenance and recovery.
import hashlib
import io
import json
import os
import tempfile

MASTER = "02-devices_config.csv"
NETWORK_TYPES = {"eth": ETHERNET_TYPES | {"air"}, "ib": {"ib", "server_ufm", JUMP_TYPE},
                 "nvsw": {"nvl", JUMP_TYPE}, "bcm": {"server_bcm"},
                 "spx": SPX_TYPES, "minerva": {"server_minerva"}}
RECORD = ".devices-classified.json"


NETWORK = {"ib": "ib", "nvl": "nvsw"}
MGMT_PORTS = {"eth0", "mgmt", "management"}


def management_peers(project, devices, selected, p2p_file=None):
    """Return one set of unique Ethernet uplinks per requested switch family."""
    peers = {name: set() for name in selected}
    targets = {name for name, kind in devices.items() if NETWORK.get(kind) in selected}
    if not targets:
        return peers
    book = Path(p2p_file) if p2p_file else project / "p2p.xlsx"
    if not book.exists() and not p2p_file and not book.is_symlink():
        return peers
    from tools import device_identity, fleet_distribution
    parser = fleet_distribution._p2p_module()
    lookup = defaultdict(set)
    for name in devices:
        lookup[device_identity.short_key(name)].add(name)
    aliases = device_identity.read_device_aliases(project / "04-device-aliases.csv")

    def resolve(raw):
        token = device_identity.normalize_alias_token(raw)
        if token not in devices:
            token = aliases.alias_to_canonical.get(token, token)
        if token in devices:
            return token
        candidates = lookup.get(device_identity.short_key(token), ())
        return next(iter(candidates)) if len(candidates) == 1 else None

    connections = defaultdict(set)
    planned = set()

    def observe(a, pa, b, pb, *, fallback=False):
        for source, port, other in ((a, pa, b), (b, pb, a)):
            if port.strip().casefold() not in MGMT_PORTS:
                continue
            target = resolve(source)
            if target not in targets or (fallback and (devices[target] != "nvl" or target in planned)):
                continue
            peer = resolve(other)
            if devices.get(peer) in ETHERNET_TYPES or devices.get(peer) == JUMP_TYPE:
                connections[target].add(peer)

    if book.is_file():
        nv = {name: SimpleNamespace(hostname=name) for name in targets if devices[name] == "nvl"}
        try:
            for link in parser.parse_p2p(book, target_devices=nv or None):
                observe(link.left_device, link.left_port, link.right_device, link.right_port)
        except parser.SetupError as exc:
            if "no worksheets with two name+port" not in str(exc):
                raise ValueError(f"{book}: {exc}") from exc
            print(f"[WARN] {book}: {exc}", file=sys.stderr)
    else:
        raise ValueError(f"P2P 文件不可读: {book}")

    planned = set(connections)
    if "nvsw" in selected and any(devices[n] == "nvl" for n in targets - planned):
        from ztp.tools import p2p_standardize
        template = p2p_standardize.discover_latest_intra_rack_workbook(project)
        if template:
            for row in p2p_standardize.load_intra_rack_links(template, project_dir=project):
                observe(*row, fallback=True)

    for target, choices in connections.items():
        if len(choices) != 1:
            raise ValueError(f"{target}: 管理口上联冲突 {sorted(choices)}")
        peers[NETWORK[devices[target]]].update(choices)
    for network in sorted(peers.keys() & {"ib", "nvsw"}):
        count = sum(NETWORK[devices[n]] == network for n in targets)
        matched = sum(NETWORK[devices[n]] == network for n in connections)
        print(f"[P2P] {network}: management={matched}/{count} uplinks={len(peers[network])}", file=sys.stderr)
    return peers


def _projections(master, types, *, p2p_file=None, jumps=None):
    with master.open(encoding="utf-8-sig", newline="") as stream:
        rows = [r for r in csv.reader(stream, strict=True)
                if any(c.strip() for c in r) and not r[0].lstrip().startswith("#")]
    header = [c.strip().lower() for c in rows[0]] if rows else []
    if "hostname" not in header or "type" not in header:
        raise ValueError(f"{master}: missing hostname or type")
    host, kind = header.index("hostname"), header.index("type")
    buffers = {key: io.StringIO(newline="") for key in NETWORK_TYPES}
    writers = {k: csv.writer(v, lineterminator="\n") for k, v in buffers.items()}
    for w in writers.values():
        w.writerow(rows[0])
    devices = {}
    for number, row in enumerate(rows[1:], 2):
        name = row[host].strip().casefold() if host < len(row) else ""
        if not name or name in devices or kind >= len(row):
            raise ValueError(f"{master}:{number}: missing type/hostname or duplicate hostname {name}")
        devices[name] = row[kind].strip().casefold()
    if jumps is None:
        jumps = management_peers(master.parent, devices, types, p2p_file)
    for row in rows[1:]:
        name = row[host].strip().casefold()
        for key in types:
            if devices[name] in NETWORK_TYPES[key]:
                writers[key].writerow(row)
            elif name in jumps[key] and devices[name] in ETHERNET_TYPES:
                derived = row.copy()
                derived[kind] = JUMP_TYPE
                writers[key].writerow(derived)
    return {k: v.getvalue().encode("utf-8") for k, v in buffers.items()}


def _record(project):
    path = project / RECORD
    if path.is_symlink():
        raise ValueError(f"invalid classification record: {path}")
    if not path.exists():
        return {}
    record = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(record, dict):
        raise ValueError(f"invalid classification record: {path}")
    return record


def generated(path):
    return (not path.is_symlink() and path.is_file() and
            _record(path.parent).get(path.name) == hashlib.sha256(path.read_bytes()).hexdigest())


def _write(path, payload, owner):
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix="."+path.name+".", delete=False) as f:
        tmp = Path(f.name)
        try:
            f.write(payload)
            if os.geteuid() == 0:
                os.fchown(f.fileno(), owner.st_uid, owner.st_gid)
            f.close()
            os.replace(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)


def _published_peers(path):
    """Reuse the last verified management endpoints for MAC/SN-only updates."""
    if path.stem not in {"ib", "nvsw"} or not generated(path):
        return set()
    with path.open(encoding="utf-8-sig", newline="") as stream:
        return {r["hostname"].strip().casefold() for r in csv.DictReader(stream)
                if r.get("type") == JUMP_TYPE}


def refresh_classifications(master, types=None, *, dry_run=False, p2p_file=None, identity_only=False):
    master = Path(master).absolute()
    project = master.parent
    types = tuple(NETWORK_TYPES if types is None else types)
    if not types or set(types) - NETWORK_TYPES.keys():
        raise ValueError("output-types: " + ",".join(NETWORK_TYPES))
    jumps = ({key: _published_peers(project / (key + ".csv")) for key in types}
             if identity_only else None)
    data = _projections(master, types, p2p_file=p2p_file, jumps=jumps)
    record = _record(project)
    pending = {}
    for key in types:
        path = project / (key + ".csv")
        if path == master:
            raise ValueError(f"{master}: input and output must differ")
        if path.is_symlink():
            if path.resolve() != master.resolve():
                raise ValueError(f"{path}: unexpected inventory symlink")
        elif path.exists():
            if path.read_bytes() == data[key]:
                record[path.name] = hashlib.sha256(data[key]).hexdigest()
                continue
            if not generated(path):
                raise ValueError(f"{master}: {path} 为独立清单，请先移至操作目录再执行分类")
        pending[path] = data[key]
        record[path.name] = hashlib.sha256(data[key]).hexdigest()
    if not dry_run:
        for path, payload in pending.items():
            _write(path, payload, project.stat())
        if record != _record(project):
            _write(project / RECORD, json.dumps(record, sort_keys=True).encode(), project.stat())
    return {key: project / (key + ".csv") for key in types}


def validate_local(path: Path, project: Path) -> None:
    master = project / MASTER
    if not master.is_file() or not path.is_file() or path.is_symlink() or len(_rows(path)) < 2:
        raise ValueError(f"{path}: missing master or empty local inventory")
    if path.stem in NETWORK_TYPES:
        records = _rows(path)
        kind = [cell.casefold() for cell in records[0][1]].index("type")
        for line, values in records[1:]:
            if kind >= len(values) or values[kind].casefold() not in NETWORK_TYPES[path.stem]:
                raise ValueError(f"{path}:{line}: type outside {path.stem} inventory")
    errors = compare(path, master)
    if errors:
        e = errors[0]
        raise ValueError(f"{path}:{e.line}: {e.hostname} {e.column} {e.kind}")


def network_path(directory: Path, project: Path, name: str) -> Path:
    local, target = directory / name, project / name
    master = project / MASTER
    if local.parent.resolve() != project.resolve() and not local.is_symlink() and local.exists():
        validate_local(local, project)
        return local
    if target.is_symlink() and target.resolve() != master.resolve():
        raise ValueError(f"{target}: unexpected inventory symlink")
    if target.is_file() and not target.is_symlink():
        # Validate the complete projection without re-reading the workbook on every poll.
        jumps = _published_peers(target)
        expected = _projections(master, (target.stem,), jumps={target.stem: jumps})
        if target.read_bytes() != expected[target.stem]:
            raise ValueError(f"{target}: 请重新执行 DAY0-Prepare/devices-classify.py")
        return target
    return master


def output_path(directory: Path, project: Path, local_name: str, project_relative: str) -> Path:
    local = directory / local_name
    return local if local.exists() and not local.is_symlink() else project / project_relative


def restrict_payload(payload: bytes, local: Path) -> bytes:
    """Use local hostnames only. Keep values and order from the effective release."""
    selection = _rows(local)
    if len(selection) < 2:
        raise ValueError(f"{local}: empty inventory")
    name = selection[0][1].index("hostname")
    wanted = {row[name].casefold() for _, row in selection[1:]}
    rows = csv.reader(io.StringIO(payload.decode("utf-8-sig"), newline=""))
    header = next(rows, [])
    index = header.index("hostname")
    output = io.StringIO(newline="")
    writer = csv.writer(output, lineterminator="\n")
    writer.writerow(header)
    for row in rows:
        if row and row[index].strip().casefold() in wanted:
            writer.writerow(row)
            wanted.remove(row[index].strip().casefold())
    if wanted:
        raise ValueError(f"{local}: outside active inventory: {', '.join(sorted(wanted))}")
    return output.getvalue().encode()
