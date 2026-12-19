#!/usr/bin/env python3
"""Read-only parsing and compilation rules migrated from the DFW01 reference.

Workbook-building, reverse-fill and file-writing commands are intentionally omitted.
Publication is handled by pipeline.py, and all design inputs remain read-only.
"""

import argparse
import copy
from collections import Counter
from dataclasses import dataclass
import ipaddress
import itertools
import json
from pathlib import Path
import re

import openpyxl
import yaml


LINK_SHEETS = {
    "IBL to B300": "ib_leaf_to_b300",
    "IBS to IBL": "ib_spine_to_ib_leaf",
    "IBL to UFM": "ib_leaf_to_ufm",
    "INL to B300": "inband_leaf_to_b300",
    "INL to Sotrage": "inband_leaf_to_storage",
    "INL to CPU": "inband_leaf_to_cpu",
    "INS to INL": "inband_spine_to_leaf",
    "Border to Spine": "border_to_spine",
    "Firewall to Edge": "firewall_to_edge",
    "OOBL to BMC": "oob_leaf_to_bmc",
    "OOBL to MGT": "oob_leaf_to_management",
    "OOB_Leaf to Spine": "oob_leaf_to_spine",
    "OOB for OOB ": "oob_for_oob",
}

def text(value):
    """Return usable worksheet text, or None for blank/placeholder cells."""
    if value is None:
        return None
    value = str(value).strip()
    if not value or value in {"#N/A", "_", "None"}:
        return None
    return value


def endpoint(device, room, rack, ru, port, transceiver=None):
    result = {
        "device": text(device),
        "room": text(room),
        "rack": text(rack),
        "ru": text(ru),
        "port_raw": text(port),
    }
    if text(transceiver):
        result["transceiver"] = text(transceiver)
    return result


def read_cluster(cluster_file):
    with cluster_file.open(encoding="utf-8") as handle:
        return yaml.safe_load(handle) or {}


@dataclass(frozen=True)
class ProjectPaths:
    """Resolved project locations derived from one cluster configuration file."""

    root: Path
    p2p_workbook: Path
    inventory_input: Path
    inventory_template: Path
    host_vars: Path
    group_vars: Path


def project_paths(cluster_file):
    """Resolve all project paths once, keeping command handlers declarative."""
    cluster = read_cluster(cluster_file)
    source = cluster.get("source_files", {})
    root = cluster_file.parent.parent
    return ProjectPaths(
        root=root,
        p2p_workbook=(root / source.get("p2p", "input/p2p.xlsx")).resolve(),
        inventory_input=(root / inventory_input_reference(source)).resolve(),
        inventory_template=(root / source.get("inventory_template", "input/Inventory Input Template.xlsx")).resolve(),
        host_vars=(root / source.get("host_vars", "inventory/host_vars")).resolve(),
        group_vars=(root / "inventory/group_vars/all").resolve(),
    )


def read_yaml_file(path):
    """Read a YAML mapping, returning an empty mapping for a missing file."""
    if not path.is_file():
        return {}
    return yaml.safe_load(path.read_text(encoding="utf-8")) or {}


def load_host_vars(host_vars_dir):
    """Load host vars keyed by effective hostname rather than filename."""
    if not host_vars_dir.is_dir():
        raise FileNotFoundError(f"host_vars directory not found: {host_vars_dir}")
    return {
        data.get("h_name", path.stem): data
        for path in sorted(host_vars_dir.glob("*.yaml"))
        for data in [read_yaml_file(path)]
    }


def inventory_input_reference(source_files):
    """Return the generated Inventory Input path, accepting the legacy key during migration."""
    return source_files.get("inventory_input") or source_files.get(
        "automation_intent", "input/Inventory Input.xlsx",
    )


DEVICE_HEADERS = {"设备名", "device", "hostname", "设备名称"}
PORT_HEADERS = {"端口", "port", "interface", "接口"}


def normalized_header(value):
    """Normalize a Chinese/English worksheet header for structural matching."""
    return re.sub(r"\s+", "", text(value) or "").lower()


def worksheet_layout(sheet):
    """Locate repeated device/port columns in a cable-schedule worksheet.

    P2P workbooks in the field commonly vary in column count and whether they
    include module, room, or rack columns.  The repeated ``设备名`` + ``端口``
    headings are more reliable than a fixed offset, so this returns the first
    two device/port pairs found on a header row.  Non-link worksheets return
    ``None`` and are ignored.
    """
    candidates = []
    for header_row in range(1, min(sheet.max_row, 10) + 1):
        values = next(sheet.iter_rows(min_row=header_row, max_row=header_row, values_only=True))
        device_columns = [index for index, value in enumerate(values) if normalized_header(value) in DEVICE_HEADERS]
        port_columns = [index for index, value in enumerate(values) if normalized_header(value) in PORT_HEADERS]
        if len(device_columns) < 2 or len(port_columns) < 2:
            continue

        # A port belonging to an endpoint is the first port after that endpoint's
        # device column, before the next endpoint begins.  This supports both the
        # 7-column standard layout and 6-column OOB layout.
        pairs = []
        for device_column in device_columns[:2]:
            following_ports = [column for column in port_columns if column > device_column]
            if following_ports:
                pairs.append((device_column, following_ports[0]))
        if len(pairs) == 2:
            candidates.append({"header_row": header_row, "a": pairs[0], "z": pairs[1]})
    # Bilingual cable schedules often contain an English helper header followed
    # by the operational Chinese header.  The last matching row is the actual
    # row immediately above the link records.
    return candidates[-1] if candidates else None


def link_type_for_sheet(sheet_name):
    """Use explicit roles when known and a stable slug for new P2P sheets."""
    if sheet_name in LINK_SHEETS:
        return LINK_SHEETS[sheet_name]
    slug = re.sub(r"[^a-z0-9]+", "_", sheet_name.lower()).strip("_")
    return slug or "p2p"


def endpoint_from_row(row, device_column, port_column):
    """Build an endpoint from a variable cable-schedule layout."""
    device = row[device_column] if len(row) > device_column else None
    port = row[port_column] if len(row) > port_column else None
    # Room/rack/RU are useful metadata but not prerequisites for parsing.  Their
    # relative locations are consistent immediately after the device in current
    # templates; retain them when present without making the parser depend on it.
    fields = list(row[device_column + 1:port_column])
    room, rack, ru = (fields + [None, None, None])[:3]
    return endpoint(device, room, rack, ru, port)


def classify_link(a_device, z_device, default_type, classification):
    """Classify a link from endpoint names, independent of source sheet titles."""
    rules = (classification or {}).get("rules", []) or []
    for rule in rules:
        patterns = rule.get("endpoint_patterns", []) or []
        if len(patterns) != 2:
            continue
        try:
            first, second = (re.search(pattern, a_device or "", re.IGNORECASE) for pattern in patterns)
            reverse_first, reverse_second = (re.search(pattern, z_device or "", re.IGNORECASE) for pattern in patterns)
        except re.error as error:
            raise ValueError(f"invalid p2p_classification endpoint_patterns in {rule!r}") from error
        if (first and reverse_second) or (second and reverse_first):
            return rule.get("link_type") or default_type, rule.get("fabric")
    return default_type, None


def filter_links(links, filters):
    """Apply declarative P2P filters while retaining raw parsing for auditability."""
    excluded_fabrics = {str(value).lower() for value in ((filters or {}).get("exclude_fabrics", []) or [])}
    if not excluded_fabrics:
        return links, Counter()
    kept, skipped = [], Counter()
    for link in links:
        fabric = str(link.get("fabric") or "").lower()
        if fabric in excluded_fabrics:
            skipped[f"filtered fabric: {fabric}"] += 1
            continue
        kept.append(link)
    return kept, skipped


def parse_links(workbook_path, classification=None):
    """Parse every cable-schedule worksheet whose headers define two endpoints."""
    workbook = openpyxl.load_workbook(workbook_path, read_only=True, data_only=True)
    links = []
    skipped = Counter()

    for sheet in workbook.worksheets:
        layout = worksheet_layout(sheet)
        if not layout:
            continue
        sheet_name = sheet.title
        link_type = link_type_for_sheet(sheet_name)
        a_device_column, a_port_column = layout["a"]
        z_device_column, z_port_column = layout["z"]

        for row_number, row in enumerate(
            sheet.iter_rows(min_row=layout["header_row"] + 1, values_only=True),
            start=layout["header_row"] + 1,
        ):
            a_end = endpoint_from_row(row, a_device_column, a_port_column)
            z_end = endpoint_from_row(row, z_device_column, z_port_column)
            values = (a_end["device"], a_end["port_raw"], z_end["device"], z_end["port_raw"])
            if not any(values):
                continue
            if not all(values):
                skipped[f"{sheet_name}: incomplete endpoint"] += 1
                continue

            link_type, fabric = classify_link(
                a_end["device"], z_end["device"], link_type, classification,
            )
            # The OOB cable schedule lists spines first.  Normalize it to the
            # managed OOB Leaf -> OOB Spine direction used by inventory intent.
            if link_type == "oob_leaf_to_spine":
                a_end, z_end = z_end, a_end
            links.append({
                "id": f"{link_type}-{row_number:04d}",
                "source": {"workbook": workbook_path.name, "sheet": sheet_name, "row": row_number},
                "link_type": link_type,
                "fabric": fabric,
                "a_end": a_end,
                "z_end": z_end,
            })

    return links, skipped




LINK_HEADERS = [
    "Source Sheet", "Source Row", "Link Type",
    "A Device", "A Port", "A Bond", "A MLAG", "A EVPN MH ID",
    "Z Device", "Z Port", "Z Bond", "Z MLAG", "Z EVPN MH ID",
    "Layer", "Port Profile", "LACP", "LACP Bypass", "P2P IP Pool", "BGP Profile",
]
P2P_INTENT_SHEET = "P2P"
LEGACY_P2P_INTENT_SHEET = "Automation Intent"
INTERFACE_INTENT_SHEET = "Interface"
INTERFACE_HEADERS = [
    "Managed Device", "Parent Port", "Cumulus Parent Interface", "Member Source Ports", "Suggested Breakout",
    "Breakout",
]
CONFIG_SHEETS = [
    ("Group Vars", ["Group", "File", "YAML Path", "Value (YAML / JSON)", "Notes"],
     [20, 18, 48, 72, 44]),
    ("Group Catalog", ["Group", "VTEP State", "VTEP Anycast Source", "Default BGP ASN Source", "Default VLAN Templates", "Notes"],
     [22, 16, 28, 26, 30, 42]),
    ("Devices", ["Hostname", "Group", "Mgmt IP", "Mgmt Gateway", "Fabric Loopback", "BGP ASN",
                 "VTEP Enabled", "VTEP Anycast IP", "vrfOOB Loopback", "vrfL12 Loopback", "vrfOSP Loopback",
                 "vrfX Loopback", "VLAN Templates Override", "EVPN MH SysMAC", "EVPN MH DF Preference",
                 "QoS RoCE State", "QoS RoCE Mode", "STP State", "STP Priority", "Notes"],
     [38, 20, 20, 24, 22, 14, 16, 24, 22, 22, 22, 22, 30, 24, 22, 16, 18, 14, 18, 36]),
    ("MLAG", ["Devices", "SysMAC", "Backup Peer IPs", "Keepalive VRF", "Peer IP", "Priorities",
                     "Peerlink Members", "Notes"],
     [76, 24, 40, 20, 18, 20, 26, 36]),
    ("VRF Catalog", ["VRF", "L3VNI", "VXLAN Interface", "Notes"], [18, 14, 20, 42]),
    ("VRF", ["Scope Type", "Scope", "VRF", "Loopback Source", "BGP Profile", "Advertise Networks From", "Notes"],
     [16, 22, 18, 26, 34, 34, 34]),
    ("VLAN", ["Scope Type", "Scope", "VLAN Template", "VRR State", "VLAN ID", "Description", "L2VNI", "VRF", "Gateway Mode", "VRR VIP", "Even IP", "Odd IP", "VRR VMAC", "IP", "IPv6", "VRR VIP6", "Even IP6", "Odd IP6", "IPv6 ND JSON", "Notes"],
     [16, 22, 28, 14, 14, 38, 14, 20, 16, 24, 24, 24, 20, 24, 12, 32, 32, 32, 72, 42]),
    ("BGP", ["BGP Profile", "IPv4 Connected", "IPv4 Static", "IPv4 Type5", "IPv4 Default", "IPv6 Connected", "IPv6 Static", "IPv6 Type5", "IPv6 Default", "EVPN AF", "Import AF", "Import From VRFs", "Import Route Map", "Notes"],
     [34, 16, 14, 14, 14, 16, 14, 14, 14, 14, 16, 30, 26, 42]),
    ("BGP Peer", ["BGP Profile", "Scope Type", "Scope", "VRF", "Peer Group", "Peer", "Peer Group Description", "Peer Type", "BFD Profile", "Enable BFD", "Peer EVPN", "Enable IPv4", "Enable IPv6", "Inbound Policy", "Outbound Policy", "Policy AF", "Password", "Soft Reconfiguration", "Weight", "Policy Direction", "Policy Name", "Notes"],
     [34, 16, 28, 18, 30, 32, 34, 16, 18, 16, 14, 16, 16, 28, 28, 20, 28, 24, 14, 22, 30, 42]),
    ("Prefix Lists", ["Prefix List", "AF", "Sequence", "Action", "Prefix", "Min Prefix Len", "Max Prefix Len", "Scope Type", "Scope", "Notes"],
     [34, 12, 12, 12, 26, 16, 16, 16, 20, 42]),
    ("Route Maps", ["Route Map", "Sequence", "Action", "Match Type", "Match Value", "Set Type", "Set Value", "Scope Type", "Scope", "Notes"],
     [42, 12, 12, 20, 34, 22, 24, 16, 20, 42]),
    ("Port Profiles", ["Profile", "Description", "Mode", "VLANs", "Native VLAN", "STP BPDU Guard", "STP Port Admin Edge", "STP Auto Edge", "STP Port AutoEdge Disable", "STP BPDU Filter", "Options JSON", "Notes"],
     [32, 34, 16, 46, 16, 20, 24, 18, 30, 20, 58, 42]),
]


def physical_port(port):
    """Return the Cumulus parent port from P2P notation such as 1/2/1."""
    return str(port).split("/")[0]


def port_sort_key(port):
    parts = str(port).split("/")
    return tuple((0, int(part)) if part.isdigit() else (1, part) for part in parts)


def compact_source_ports(ports):
    """Render contiguous source ports as a compact Input range when possible."""
    values = sorted({str(port).strip() for port in ports if str(port).strip()}, key=port_sort_key)
    groups = {}
    for value in values:
        match = re.fullmatch(r"(.*?)(\d+)", value)
        if not match:
            groups.setdefault(value, []).append(None)
            continue
        groups.setdefault(match.group(1), []).append(int(match.group(2)))

    compacted = []
    for prefix in sorted(groups, key=port_sort_key):
        numbers = groups[prefix]
        if numbers == [None]:
            compacted.append(prefix)
            continue
        for start_index in range(len(numbers)):
            if start_index and numbers[start_index] == numbers[start_index - 1] + 1:
                continue
            end_index = start_index
            while end_index + 1 < len(numbers) and numbers[end_index + 1] == numbers[end_index] + 1:
                end_index += 1
            first, last = numbers[start_index], numbers[end_index]
            compacted.append(f"{prefix}{first}" if first == last else f"{prefix}{first}-{last}")
    return ", ".join(compacted)


def expand_source_ports(value, row_number):
    """Expand Interface source-port lists and compact ranges such as 1-4 or 1/1/1-4."""
    ports = []
    for token in (part.strip() for part in re.split(r"[,\n\r]+", str(value or ""))):
        if not token:
            continue
        if "-" not in token:
            ports.append(token)
            continue
        start, end = (part.strip() for part in token.split("-", 1))
        start_match = re.fullmatch(r"(.*?)(\d+)", start)
        end_match = re.fullmatch(r"(.*?)(\d+)", end)
        if not start_match or not end_match:
            raise ValueError(f"Interface row {row_number}: invalid Member Source Ports range {token!r}")
        prefix = start_match.group(1)
        end_prefix = end_match.group(1)
        if not end_prefix:
            end_prefix = prefix
        if prefix != end_prefix:
            raise ValueError(f"Interface row {row_number}: range {token!r} must keep the same port prefix")
        first, last = int(start_match.group(2)), int(end_match.group(2))
        if first > last:
            raise ValueError(f"Interface row {row_number}: range {token!r} must be ascending")
        if len(ports) + last - first + 1 > 4096:
            raise ValueError(f"Interface row {row_number}: too many expanded source ports")
        ports.extend(f"{prefix}{number}" for number in range(first, last + 1))
    return ports


def expand_parent_interfaces(value, row_number):
    """Expand a Cumulus parent range such as ``swp1-10`` into interface names."""
    interfaces = []
    for token in (part.strip() for part in re.split(r"[,\n\r]+", str(value or ""))):
        if not token:
            continue
        if "-" not in token:
            interfaces.append(token)
            continue
        start, end = (part.strip() for part in token.split("-", 1))
        start_match = re.fullmatch(r"(.*?)(\d+)", start)
        end_match = re.fullmatch(r"(.*?)(\d+)", end)
        if not start_match or not end_match:
            raise ValueError(f"Interface row {row_number}: invalid Cumulus Parent Interface range {token!r}")
        prefix = start_match.group(1)
        end_prefix = end_match.group(1) or prefix
        if prefix != end_prefix:
            raise ValueError(f"Interface row {row_number}: range {token!r} must keep the same interface prefix")
        first, last = int(start_match.group(2)), int(end_match.group(2))
        if first > last:
            raise ValueError(f"Interface row {row_number}: range {token!r} must be ascending")
        if len(interfaces) + last - first + 1 > 4096:
            raise ValueError(f"Interface row {row_number}: too many expanded parent ports")
        interfaces.extend(f"{prefix}{number}" for number in range(first, last + 1))
    return interfaces


def suggested_breakout(ports):
    """Only suggest supported Cumulus breakout modes: x2 or x4."""
    depth = {len(str(port).split("/")) for port in ports}
    if len(depth) != 1:
        return None
    if depth == {3}:
        return "x4"
    if depth == {2} and len(ports) == 2:
        return "x2"
    return None


def interface_rows(links, hosts=None):
    """Build compact switch-breakout records for the Interface worksheet."""
    interfaces = {}
    for link in links:
        for end in ("a_end", "z_end"):
            device = link[end]["device"]
            # The raw P2P workbook documents servers and other external
            # endpoints too.  Interface is only an override sheet for the
            # managed Cumulus inventory, so exclude devices without host_vars.
            if hosts and device not in hosts:
                continue
            port = link[end]["port_raw"]
            interface = resolve_p2p_interface(device, hosts.get(device, {}) if hosts else {}, port)
            parent = parent_cumulus_interface(interface)
            item = interfaces.setdefault((device, parent), {"ports": set()})
            item["ports"].add(port)

    records = []
    for (device, parent), item in sorted(interfaces.items(), key=lambda value: (value[0][0], port_sort_key(value[0][1]))):
        ports = sorted(item["ports"], key=port_sort_key)
        breakout = suggested_breakout(ports)
        # Interface is deliberately a switch-breakout override sheet.  Direct
        # server links need no entry because ordinary numeric ports are
        # inferred as swpN during rendering.
        if breakout:
            records.append((device, parent, compact_source_ports(ports), breakout))

    compacted = []
    grouped = {}
    for device, parent, members, breakout in records:
        match = re.fullmatch(r"swp(\d+)", parent)
        if not match:
            compacted.append([device, parent, parent, members, breakout, None])
            continue
        grouped.setdefault((device, breakout), []).append((int(match.group(1)), members))

    for (device, breakout), entries in sorted(grouped.items()):
        entries.sort()
        run = []
        def flush_run():
            nonlocal run
            for start in range(0, len(run), 10):
                chunk = run[start:start + 10]
                first, last = chunk[0][0], chunk[-1][0]
                parent = f"swp{first}" if first == last else f"swp{first}-{last}"
                compacted.append([device, parent, parent, ", ".join(members for _, members in chunk), breakout, breakout])
            run = []
        for entry in entries:
            if run and entry[0] != run[-1][0] + 1:
                flush_run()
            run.append(entry)
        if run:
            flush_run()
    def interface_row_sort_key(row):
        match = re.match(r"swp(\d+)", str(row[1]))
        return row[0], int(match.group(1)) if match else float("inf"), str(row[1])
    return sorted(compacted, key=interface_row_sort_key)












def cumulus_interface(port):
    """Translate source P2P port notation into the Cumulus host-var interface."""
    parts = str(port).split("/")
    if not all(part.isdigit() for part in parts):
        return str(port)
    if len(parts) == 1:
        return f"swp{parts[0]}"
    if len(parts) == 2:
        return f"swp{parts[0]}s{int(parts[1]) - 1}"
    if len(parts) == 3:
        lane = (int(parts[1]) - 1) * 2 + int(parts[2]) - 1
        return f"swp{parts[0]}s{lane}"
    return str(port)


def interface_candidates(port):
    """Return platform-neutral candidate Cumulus names for a raw P2P port."""
    candidates = [cumulus_interface(port)]
    parts = str(port).split("/")
    if len(parts) == 2 and all(part.isdigit() for part in parts):
        candidates.extend([f"swp{parts[1]}", f"swp{int(parts[1]) + 1}"])
    return list(dict.fromkeys(candidates))


def resolve_host_interface(host_ports, port):
    """Use declared host-var interfaces to resolve platform-specific P2P notation."""
    for candidate in interface_candidates(port):
        if candidate in host_ports:
            return candidate
    return cumulus_interface(port)


def resolve_p2p_interface(device, host_ports, port):
    """Resolve P2P source ports, including direct 1/N numbering on OOB switches.

    The P2P workbook uses ``1/N`` for two distinct conventions. On fabric
    ports it can identify a breakout lane; on OOBLeaf/OOBSpine devices it is
    the direct front-panel port N and must map to ``swpN``.
    """
    parts = str(port).split("/")
    if (
        ("OOBLeaf" in str(device) or "OOBSpine" in str(device))
        and len(parts) == 2
        and all(part.isdigit() for part in parts)
    ):
        return f"swp{int(parts[1])}"
    return resolve_host_interface(host_ports, port)


def parent_cumulus_interface(interface):
    """Return swpN from either swpN or a breakout child such as swpNs2."""
    if interface.startswith("swp") and "s" in interface[3:]:
        return "swp" + interface[3:].split("s", 1)[0]
    return interface


def normalize_breakout(value):
    """Normalize host-var notation (2x/4x) to the intent notation (x2/x4)."""
    if value is None:
        return None
    value = str(value).strip().lower()
    return {"2x": "x2", "4x": "x4", "x2": "x2", "x4": "x4"}.get(value)


def host_var_index(host_vars_dir):
    """Index interfaces and bond-member settings by hostname and interface."""
    index = {}
    for host_file in sorted(host_vars_dir.glob("*.yaml")):
        data = yaml.safe_load(host_file.read_text(encoding="utf-8")) or {}
        hostname = data.get("h_name", host_file.stem)
        interfaces = data.get("interfaces", {}) or {}
        bonds = data.get("bonds", {}) or {}
        port_data = index.setdefault(hostname, {})

        for interface, values in interfaces.items():
            if isinstance(values, dict):
                port_data.setdefault(interface, {}).update({
                    "description": values.get("description"),
                    "port_profile": values.get("sw_port_profile"),
                    "breakout": normalize_breakout(values.get("breakout")),
                })

        for bond_name, values in bonds.items():
            if not isinstance(values, dict):
                continue
            for member in values.get("bond_members", []) or []:
                record = port_data.setdefault(member, {})
                record.update({
                    key: value for key, value in {
                        "bond": bond_name,
                        "bond_description": values.get("description"),
                        "port_profile": values.get("sw_port_profile"),
                        "evpn_mh_id": values.get("evpn_mh_id"),
                        "lacp": values.get("mode"),
                        "lacp_bypass": values.get("lacp_bypass"),
                    }.items() if value is not None
                })
    return index






def inventory_group(hostname):
    """Infer the inventory group label when reverse-importing host_vars."""
    name = str(hostname).lower()
    for token, group in (
        ("borderleaf", "border_leaf"), ("oobspine", "oob_spine"), ("oobleaf", "oob_leaf"),
        ("inbandspine", "ns_spine"), ("inbandleaf", "ns_leaf"),
        ("cpuleaf", "ns_leaf"), ("hpsleaf", "ns_leaf"), ("firewall", "external_fw"),
    ):
        if token in name:
            return group
    return "switch"


def sheet_headers(sheet):
    return {cell.value: cell.column for cell in sheet[1] if cell.value}




def inventory_group_vars(cluster_file):
    """Load the group-vars documents that mirror the Excel intent sheets."""
    root = project_paths(cluster_file).group_vars
    result = {}
    for name in ("vlan_profiles", "bgp_profiles", "commons", "sw_port_profiles"):
        result[name] = read_yaml_file(root / f"{name}.yaml")
    return result




def intent_breakout_to_hostvar(value):
    """Translate the Intent worksheet's x2/x4 notation to host-var notation."""
    value = normalize_breakout(value)
    return {"x2": "2x", "x4": "4x"}.get(value)


def breakout_member_interface(parent, source_port, breakout):
    """Return the Cumulus breakout child corresponding to one source port."""
    parts = str(source_port).split("/")
    if not all(part.isdigit() for part in parts):
        return None
    if len(parts) == 2:
        lane = int(parts[1]) - 1
    elif len(parts) == 3:
        lane = (int(parts[1]) - 1) * 2 + int(parts[2]) - 1
    else:
        return None
    limit = 2 if normalize_breakout(breakout) == "x2" else 4
    if lane < 0 or lane >= limit:
        return None
    return f"{parent}s{lane}"


def as_boolean(value):
    """Keep true/false intent cells as YAML booleans when possible."""
    if isinstance(value, bool) or value is None:
        return value
    if isinstance(value, str):
        normalized = value.strip().lower()
        if normalized in {"true", "yes"}:
            return True
        if normalized in {"false", "no"}:
            return False
    return value


def generated_port_profile(value):
    """Resolve an Intent Port Profile cell to a profile reference and definition.

    A single VLAN ID becomes an access profile.  A comma-separated VLAN list,
    a VLAN range, or a combination of both becomes a trunk profile.  Any value
    that is not a VLAN expression is intentionally treated as the name of an
    existing profile and therefore has no generated definition.
    """
    if isinstance(value, float) and value.is_integer():
        value = int(value)
    raw = text(value)
    if not raw:
        return None, None

    tokens = [token.strip() for token in raw.split(",")]
    vlan_tokens = []
    for token in tokens:
        match = re.fullmatch(r"(\d+)(?:\s*-\s*(\d+))?", token)
        if not match:
            return raw, None
        start = int(match.group(1))
        end = int(match.group(2) or start)
        if not (1 <= start <= end <= 4094):
            raise ValueError(f"invalid VLAN expression {raw!r}; VLAN IDs must be 1-4094 and ranges ascending")
        vlan_tokens.append(str(start) if start == end else f"{start}-{end}")

    if len(vlan_tokens) == 1 and "-" not in vlan_tokens[0]:
        vlan = vlan_tokens[0]
        return f"ACCESS_VLAN_{vlan}", {
            "sw_port_mode": "access",
            "access_vlan": int(vlan),
        }

    name_parts = [token.replace("-", "_TO_") for token in vlan_tokens]
    if len(vlan_tokens) == 1:
        profile_name = f"TRUNK_VLAN_RANGE_{name_parts[0]}"
        definition = {
            "sw_port_mode": "trunk",
            "trunk_allowed_vlan_list": vlan_tokens,
        }
    else:
        prefix = "TRUNK_VLANS" if all("-" not in token for token in vlan_tokens) else "TRUNK_VLAN_LIST"
        profile_name = f"{prefix}_{'_'.join(name_parts)}"
        definition = {
            "sw_port_mode": "trunk",
            "trunk_allowed_vlan_list": [int(token) if "-" not in token else token for token in vlan_tokens],
        }
    return profile_name, definition


def intent_description(value, peer_device, peer_port, include_peer_port=True):
    """Keep a user-defined description, otherwise derive it from the far end."""
    if text(value):
        return text(value)
    if not peer_device:
        return None
    return f"to_{peer_device}_{peer_port}" if include_peer_port and peer_port else f"to_{peer_device}"


def multihoming_request(value, field_name):
    """Normalize an A/Z multihoming Intent cell to None, auto, or an explicit ID."""
    if isinstance(value, bool):
        return "auto" if value else None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    raw = text(value)
    if not raw or raw.lower() in {"false", "no"}:
        return None
    if raw.lower() in {"true", "yes"}:
        return "auto"
    if raw.isdigit() and int(raw) > 0:
        return int(raw)
    raise ValueError(f"invalid {field_name} value {raw!r}; use true, false, or a positive integer")


def automatic_bond_index(interface, breakout):
    """Derive a stable bond/MLAG ID from a direct or breakout Cumulus port."""
    match = re.fullmatch(r"swp(\d+)(?:s(\d+))?", str(interface))
    if not match:
        raise ValueError(f"cannot derive an automatic bond ID from interface {interface!r}")
    parent = int(match.group(1))
    lane = match.group(2)
    if lane is None:
        return parent
    mode = normalize_breakout(breakout)
    factor = {"x2": 2, "x4": 4}.get(mode)
    if factor is None:
        raise ValueError(f"breakout interface {interface!r} has no supported x2/x4 Intent breakout")
    lane = int(lane)
    if lane >= factor:
        raise ValueError(f"breakout lane {interface!r} is outside {mode}")
    return (parent - 1) * factor + lane + 1


def resolve_bond_intent(bond_value, mlag_value, interface, breakout):
    """Resolve the selected A/Z Bond and A/Z MLAG cells for one local port."""
    bond = text(bond_value)
    request = multihoming_request(mlag_value, "MLAG")
    if request is None:
        return bond, None
    mlag_id = automatic_bond_index(interface, breakout) if request == "auto" else request
    return bond or f"bond{mlag_id}", mlag_id


def resolve_evpn_mh_intent(bond_value, evpn_mh_value, interface, breakout):
    """Resolve the selected A/Z EVPN MH ID cell for one local port."""
    bond = text(bond_value)
    request = multihoming_request(evpn_mh_value, "EVPN MH ID")
    if request is None:
        return bond, None
    evpn_mh_id = automatic_bond_index(interface, breakout) if request == "auto" else request
    return bond or f"bond{evpn_mh_id}", evpn_mh_id


def link_endpoints_for_host(row, headers, hostname):
    """Return the local source port and peer endpoint for one rendered host."""
    # XLSX writers can omit trailing empty cells from a visually blank row.
    # Read through intent_cell() so such rows are ignored rather than raising
    # IndexError while rendering every host.
    a_device = text(intent_cell(row, headers, "A Device"))
    z_device = text(intent_cell(row, headers, "Z Device"))
    if hostname == a_device:
        return text(intent_cell(row, headers, "A Port")), z_device, text(intent_cell(row, headers, "Z Port")), "A"
    if hostname == z_device:
        return text(intent_cell(row, headers, "Z Port")), a_device, text(intent_cell(row, headers, "A Port")), "Z"
    return None, None, None, None


def intent_cell(row, headers, column):
    """Read an Intent cell safely when Excel omits trailing blank cells."""
    index = headers[column]
    return row[index] if index < len(row) else None


def source_port_mappings(parents, members, breakout, row_number, parent_expression):
    """Use the same source-port to Cumulus parent mapping for rendering and AIR."""
    source_interfaces = {}
    for source_port in expand_source_ports(members, row_number):
        source_parent = physical_port(source_port)
        inferred_parent = f"swp{int(source_parent)}" if str(source_parent).isdigit() else None
        if len(parents) == 1:
            mapped_parent = parents[0]
        elif inferred_parent in parents:
            mapped_parent = inferred_parent
        else:
            raise ValueError(
                f"Interface row {row_number}: source port {source_port!r} cannot be matched to parent range {parent_expression!r}; "
                "use a single parent row or ensure its source-port first number matches swpN"
            )
        source_interfaces[source_port] = {"parent": mapped_parent, "breakout": breakout}
    return source_interfaces


def direct_interface_fallback(source_port):
    """Safely infer swpN only from non-breakout numeric port notation."""
    parts = str(source_port).split("/")
    if len(parts) == 1 and parts[0].isdigit():
        return f"swp{int(parts[0])}"
    if len(parts) == 2 and all(part.isdigit() for part in parts):
        return f"swp{int(parts[1])}"
    return None


def is_management_port(source_port):
    """Return whether an intent endpoint denotes a management-only NIC.

    ``MGT`` is used in the source P2P workbook to document a switch's
    dedicated management-port connection to the OOB fabric.  That connection
    is represented by ``mgmt_ip``/``mgmt_gw`` in host vars, not by a Cumulus
    data-plane interface under ``interfaces``.
    """
    return str(source_port).strip().upper() in {"MGT", "MGMT", "ETH0"}


def is_border_leaf(device):
    """Identify BorderLeaf devices whose two-part source ports are direct."""
    group = re.sub(r"[^a-z0-9]", "", str(device.get("Group") or "").lower())
    return "borderleaf" in group


def prefer_value(values, name, warnings):
    """Return one nonblank intent value, noting conflicting user input."""
    choices = list(dict.fromkeys(value for value in values if value not in (None, "")))
    if len(choices) > 1:
        warnings.append(f"conflicting {name}: {choices}")
        return None
    return choices[0] if choices else None


def interface_sort_key(interface):
    """Natural ordering for swp1, swp1s0, swp2, … in generated YAML."""
    interface = str(interface)
    if interface.startswith("swp"):
        suffix = interface[3:]
        parent, separator, lane = suffix.partition("s")
        if parent.isdigit() and (not separator or lane.isdigit()):
            return (0, int(parent), int(lane) if separator else -1)
    return (1, interface, -1)


def bond_sort_key(bond):
    """Natural ordering for bond1, bond2, …, bond10 instead of lexical order."""
    match = re.fullmatch(r"bond(\d+)", str(bond))
    if match:
        return (0, int(match.group(1)))
    return (1, str(bond))


def pair_values(value, field_name, row_number):
    """Read exactly two comma-separated values from one MLAG pair row."""
    values = [item.strip() for item in re.split(r"[,\n\r]+", str(value or "")) if item and item.strip()]
    if len(values) != 2:
        raise ValueError(
            f"MLAG Intent row {row_number}: {field_name} must contain exactly two comma-separated values"
        )
    return values


def mlag_intent_by_device(workbook):
    """Expand one paired MLAG Intent row into per-device host-vars values."""
    if "MLAG" not in workbook.sheetnames:
        return {}
    sheet = workbook["MLAG"]
    headers = {cell: index for index, cell in enumerate(next(sheet.iter_rows(values_only=True)))}
    required = {
        "Devices", "SysMAC", "Backup Peer IPs", "Keepalive VRF", "Peer IP", "Priorities", "Peerlink Members",
    }
    missing = required - set(headers)
    if missing:
        raise ValueError(f"MLAG Intent is missing columns: {sorted(missing)}")

    devices = {}
    for row_number, row in enumerate(sheet.iter_rows(min_row=2, values_only=True), start=2):
        if not any(value not in (None, "") for value in row):
            continue
        names = pair_values(row[headers["Devices"]], "Devices", row_number)
        # The two Devices values always form one MLAG pair, so their peer
        # relationship is deterministic and does not need a duplicate column.
        peers = [names[1], names[0]]
        backup_ips = pair_values(row[headers["Backup Peer IPs"]], "Backup Peer IPs", row_number)
        priorities = pair_values(row[headers["Priorities"]], "Priorities", row_number)
        sysmac = text(row[headers["SysMAC"]])
        keepalive_vrf = text(row[headers["Keepalive VRF"]])
        peer_ip = text(row[headers["Peer IP"]])
        peerlink_members = [member.strip() for member in str(row[headers["Peerlink Members"]] or "").split(",") if member.strip()]
        if not sysmac or not peerlink_members:
            raise ValueError(f"MLAG Intent row {row_number}: SysMAC and Peerlink Members are required")
        for index, device in enumerate(names):
            if device in devices:
                raise ValueError(f"MLAG Intent row {row_number}: duplicate device {device!r}")
            try:
                priority = int(priorities[index])
            except ValueError as error:
                raise ValueError(f"MLAG Intent row {row_number}: invalid priority {priorities[index]!r}") from error
            devices[device] = {
                "peer_device": peers[index],
                "sysmac": sysmac,
                "backup_peer_ip": backup_ips[index],
                "keepalive_vrf": keepalive_vrf,
                "peer_ip": peer_ip,
                "priority": priority,
                "peerlink_members": peerlink_members,
            }
    return devices


def intent_records(workbook, sheet_name):
    """Return rows as header-keyed records for a simple Intent worksheet."""
    if sheet_name not in workbook.sheetnames:
        return []
    sheet = workbook[sheet_name]
    rows = sheet.iter_rows(values_only=True)
    headers = next(rows, None)
    if not headers:
        return []
    return [
        {header: row[index] if index < len(row) else None for index, header in enumerate(headers) if header}
        for row in rows
        if any(value not in (None, "") for value in row)
    ]


def inventory_group_names(cluster_file):
    """Return the existing INI inventory group names plus Ansible's ``all``."""
    inventory_file = cluster_file.parent / "inventory.ini"
    if not inventory_file.is_file():
        raise FileNotFoundError(f"inventory group source not found: {inventory_file}")
    groups = {"all"}
    for line in inventory_file.read_text(encoding="utf-8").splitlines():
        match = re.match(r"^\[([^\]:]+)(?::(?:children|vars))?\]$", line.strip())
        if match:
            groups.add(match.group(1))
    return groups


def yaml_cell_value(value, sheet_name, row_number, value_type=None):
    """Parse the generic YAML/JSON value cells without evaluating code."""
    if isinstance(value, (bool, int, float)):
        return value
    raw = text(value)
    if raw is None:
        raise ValueError(f"{sheet_name} row {row_number}: Value (YAML / JSON) is required")
    try:
        if any(isinstance(token, yaml.tokens.AliasToken) for token in yaml.scan(raw)):
            raise ValueError(f"{sheet_name} row {row_number}: YAML aliases are not supported")
        parsed = yaml.safe_load(raw)
    except yaml.YAMLError as error:
        raise ValueError(f"{sheet_name} row {row_number}: invalid YAML / JSON value") from error
    kind = (text(value_type) or "auto").lower()
    expected = {"string": str, "integer": int, "boolean": bool, "list": list, "object": dict}
    if kind not in {"auto", *expected}:
        raise ValueError(f"{sheet_name} row {row_number}: Value Type must be auto, string, integer, boolean, list, or object")
    if kind in expected and (not isinstance(parsed, expected[kind]) or (kind == "integer" and isinstance(parsed, bool))):
        raise ValueError(f"{sheet_name} row {row_number}: Value does not match Value Type {kind!r}")
    return parsed


def set_yaml_path(mapping, key_path, value, sheet_name, row_number):
    """Set one dot-delimited path and reject conflicting Input rows."""
    keys = [int(key) if key.strip().isdigit() else key.strip() for key in str(key_path or "").split(".") if key.strip()]
    if not keys:
        raise ValueError(f"{sheet_name} row {row_number}: YAML Path is required")
    current = mapping
    for key in keys[:-1]:
        existing = current.get(key)
        if existing is None:
            current[key] = {}
        elif not isinstance(existing, dict):
            raise ValueError(f"{sheet_name} row {row_number}: cannot nest under scalar key {key!r}")
        current = current[key]
    final_key = keys[-1]
    if final_key in current and current[final_key] != value:
        raise ValueError(f"{sheet_name} row {row_number}: conflicting value for {key_path!r}")
    current[final_key] = value


def merge_yaml_mapping(base, override):
    """Merge mapping overrides recursively without mutating the Input row data."""
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(base.get(key), dict):
            merge_yaml_mapping(base[key], value)
        else:
            base[key] = value


def dhcp_relay_record(row, row_number):
    """Translate one DHCP Relays worksheet row to the Ansible data model."""
    vrf = text(row.get("VRF"))
    interfaces = [item.strip() for item in (text(row.get("Interfaces")) or "").split(",") if item.strip()]
    servers = [item.strip() for item in (text(row.get("Servers")) or "").split(",") if item.strip()]
    upstream = [item.strip() for item in (text(row.get("Upstream Interfaces")) or "").split(",") if item.strip()]
    giaddr = text(row.get("GIADDR"))
    if not all((vrf, interfaces, servers, upstream)):
        raise ValueError(
            f"DHCP Relays row {row_number}: VRF, Interfaces, Servers, and Upstream Interfaces are required"
        )
    for server in servers:
        try:
            ipaddress.ip_address(server)
        except ValueError as error:
            raise ValueError(f"DHCP Relays row {row_number}: invalid server IP {server!r}") from error
    result = {"vrf": vrf, "interfaces": interfaces, "servers": servers, "upstream": upstream}
    if giaddr:
        result["giaddr"] = giaddr
    group = text(row.get("Server Group"))
    if group:
        result["server_group"] = group
    source = text(row.get("Source IP"))
    if source:
        if source not in {"giaddress", "auto"}:
            try:
                ipaddress.IPv4Address(source)
            except ValueError as error:
                raise ValueError(f"DHCP Relays row {row_number}: invalid Source IP {source!r}") from error
        result["source_ip"] = source
    return result


def host_var_overrides_from_intent(workbook, hostname):
    """Return generic, device-only YAML overrides from the Host Vars worksheet."""
    overrides = {}
    for row_number, row in enumerate(intent_records(workbook, "Host Vars"), start=2):
        if text(row.get("Hostname")) != hostname:
            continue
        set_yaml_path(
            overrides,
            text(row.get("YAML Path")),
            yaml_cell_value(row.get("Value (YAML / JSON)"), "Host Vars", row_number, row.get("Value Type")),
            "Host Vars",
            row_number,
        )
    return overrides


def dhcp_relays_for_host(workbook, hostname):
    """Return host-scoped DHCP relay records. Group scope is rendered separately."""
    relays = []
    for row_number, row in enumerate(intent_records(workbook, "DHCP Relays"), start=2):
        scope_type = (text(row.get("Scope Type")) or "").lower()
        scope = text(row.get("Scope"))
        if scope_type in {"host", "device"} and scope == hostname:
            relays.append(dhcp_relay_record(row, row_number))
        elif scope_type not in {"host", "device", "group"}:
            raise ValueError(f"DHCP Relays row {row_number}: Scope Type must be host, device, or group")
    return relays


def policy_scope(row, row_number, sheet_name, groups):
    """Validate and return the existing inventory group that owns a policy rule."""
    scope_type = (text(row.get("Scope Type")) or "").lower()
    scope = text(row.get("Scope"))
    if scope_type != "group":
        raise ValueError(f"{sheet_name} row {row_number}: Scope Type must be group")
    if scope not in groups:
        raise ValueError(f"{sheet_name} row {row_number}: Group {scope!r} is not defined in inventory/inventory.ini")
    return scope


def policy_sequence(value, row_number, sheet_name):
    """Parse a route-policy sequence number from an Excel cell."""
    try:
        sequence = int(value)
    except (TypeError, ValueError) as error:
        raise ValueError(f"{sheet_name} row {row_number}: Sequence must be a positive integer") from error
    if sequence <= 0:
        raise ValueError(f"{sheet_name} row {row_number}: Sequence must be a positive integer")
    return sequence


def policy_prefix_length(value, column, row_number):
    """Parse an optional IPv4/IPv6 prefix-length selector."""
    if value in (None, ""):
        return None
    try:
        length = int(value)
    except (TypeError, ValueError) as error:
        raise ValueError(f"Prefix Lists row {row_number}: {column} must be an integer") from error
    if not 0 <= length <= 128:
        raise ValueError(f"Prefix Lists row {row_number}: {column} must be between 0 and 128")
    return length


def policy_vars_from_intent(cluster_file, workbook):
    """Compile Prefix Lists and Route Maps into scoped common_policies files."""
    groups = inventory_group_names(cluster_file)
    rendered = {}
    prefix_rows = intent_records(workbook, "Prefix Lists")
    route_rows = intent_records(workbook, "Route Maps")
    prefix_headers = {"Prefix List", "AF", "Sequence", "Action", "Prefix", "Min Prefix Len", "Max Prefix Len", "Scope Type", "Scope"}
    route_headers = {"Route Map", "Sequence", "Action", "Match Type", "Match Value", "Set Type", "Set Value", "Scope Type", "Scope"}
    if prefix_rows:
        missing = prefix_headers - set(prefix_rows[0])
        if missing:
            raise ValueError(f"Prefix Lists is missing columns: {sorted(missing)}")
    if route_rows:
        missing = route_headers - set(route_rows[0])
        if missing:
            raise ValueError(f"Route Maps is missing columns: {sorted(missing)}")

    def policy_document(group):
        return rendered.setdefault(group, {"common_policies": {}})["common_policies"]

    for row_number, row in enumerate(prefix_rows, start=2):
        name = text(row.get("Prefix List"))
        if not name:
            continue
        group = policy_scope(row, row_number, "Prefix Lists", groups)
        af = (text(row.get("AF")) or "ipv4").lower()
        if af not in {"ipv4", "ipv6"}:
            raise ValueError(f"Prefix Lists row {row_number}: AF must be ipv4 or ipv6")
        action = (text(row.get("Action")) or "permit").lower()
        if action not in {"permit", "deny"}:
            raise ValueError(f"Prefix Lists row {row_number}: Action must be permit or deny")
        prefix = text(row.get("Prefix"))
        if not prefix:
            raise ValueError(f"Prefix Lists row {row_number}: Prefix is required")
        try:
            parsed_prefix = ipaddress.ip_network(prefix, strict=False)
        except ValueError as error:
            raise ValueError(f"Prefix Lists row {row_number}: invalid Prefix {prefix!r}") from error
        if parsed_prefix.version != (4 if af == "ipv4" else 6):
            raise ValueError(f"Prefix Lists row {row_number}: Prefix AF does not match {af}")
        minimum = policy_prefix_length(row.get("Min Prefix Len"), "Min Prefix Len", row_number)
        maximum = policy_prefix_length(row.get("Max Prefix Len"), "Max Prefix Len", row_number)
        if minimum is not None and maximum is not None and minimum > maximum:
            raise ValueError(f"Prefix Lists row {row_number}: Min Prefix Len cannot exceed Max Prefix Len")
        sequence = policy_sequence(row.get("Sequence"), row_number, "Prefix Lists")
        prefix_list = policy_document(group).setdefault("prefix_list", {}).setdefault(name, {})
        if "type" in prefix_list and prefix_list["type"] != af:
            raise ValueError(f"Prefix Lists row {row_number}: conflicting AF for {name!r} in group {group!r}")
        prefix_list["type"] = af
        rule = {"action": action, "match": str(parsed_prefix)}
        if minimum is not None:
            rule["min_prefix_len"] = minimum
        if maximum is not None:
            rule["max_prefix_len"] = maximum
        existing = prefix_list.get(sequence)
        if existing is not None and existing != rule:
            raise ValueError(f"Prefix Lists row {row_number}: conflicting rule {sequence} for {name!r} in group {group!r}")
        prefix_list[sequence] = rule

    match_keys = {
        "ip-prefix-list": "ip_prefix_list",
        "source-protocol": "source_protocol",
        "type": "type",
        "interface": "interface",
    }
    set_keys = {
        "community": "community",
        "ext-community-rt": "ext_community_rt",
        "ext-community-bw": "ext_community_bw",
        "as-path-prepend": "as_path_prepend",
    }
    for row_number, row in enumerate(route_rows, start=2):
        name = text(row.get("Route Map"))
        if not name:
            continue
        group = policy_scope(row, row_number, "Route Maps", groups)
        action = (text(row.get("Action")) or "").lower()
        if action not in {"permit", "deny"}:
            raise ValueError(f"Route Maps row {row_number}: Action must be permit or deny")
        sequence = policy_sequence(row.get("Sequence"), row_number, "Route Maps")
        route_map = policy_document(group).setdefault("route_map", {}).setdefault(name, {})
        rule = route_map.setdefault(sequence, {"action": action})
        if rule["action"] != action:
            raise ValueError(f"Route Maps row {row_number}: conflicting Action for {name!r} rule {sequence}")
        match_type, match_value = (text(row.get("Match Type")) or "").lower(), text(row.get("Match Value"))
        if match_type or match_value:
            if not match_type or not match_value:
                raise ValueError(f"Route Maps row {row_number}: Match Type and Match Value must be set together")
            if match_type not in match_keys:
                raise ValueError(f"Route Maps row {row_number}: unsupported Match Type {match_type!r}")
            rule.setdefault("match", {})[match_keys[match_type]] = match_value
        set_type, set_value = (text(row.get("Set Type")) or "").lower(), text(row.get("Set Value"))
        if set_type or set_value:
            if not set_type or not set_value:
                raise ValueError(f"Route Maps row {row_number}: Set Type and Set Value must be set together")
            if set_type not in set_keys:
                raise ValueError(f"Route Maps row {row_number}: unsupported Set Type {set_type!r}")
            if set_type == "community":
                communities = re.split(r"[,\s]+", set_value.strip())
                if not all(re.fullmatch(r"(?:[0-9]+:[0-9]+|additive|no-export|no-advertise|local-AS|internet)", c) for c in communities):
                    raise ValueError(f"Route Maps row {row_number}: invalid community value")
                rule.setdefault("set", {}).setdefault("community", {}).update({c: {} for c in communities})
            else:
                rule.setdefault("set", {})[set_keys[set_type]] = set_value
    # Preserve the historical IPv4 default for prefix-list matches while
    # allowing rules such as ``match source-protocol connected`` to remain
    # protocol-agnostic when no explicit type row is present.
    for document in rendered.values():
        common = document["common_policies"]
        prefix_lists = common.get("prefix_list", {})
        for route_map in common.get("route_map", {}).values():
            for rule in route_map.values():
                match = rule.get("match", {})
                prefix_name = match.get("ip_prefix_list")
                if prefix_name and "type" not in match:
                    match["type"] = prefix_lists.get(prefix_name, {}).get("type", "ipv4")
    return rendered


def group_vars_from_intent(cluster_file, workbook):
    """Build group/file mappings from Group Vars plus group-scoped DHCP Relay Intent."""
    groups = inventory_group_names(cluster_file)
    rendered = {}
    for row_number, row in enumerate(intent_records(workbook, "Group Vars"), start=2):
        group, file_name = text(row.get("Group")), text(row.get("File"))
        if group not in groups:
            raise ValueError(f"Group Vars row {row_number}: Group {group!r} is not defined in inventory/inventory.ini")
        if not file_name or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", file_name):
            raise ValueError(f"Group Vars row {row_number}: File must be a safe YAML basename")
        document = rendered.setdefault((group, file_name), {})
        set_yaml_path(
            document,
            text(row.get("YAML Path")),
            yaml_cell_value(row.get("Value (YAML / JSON)"), "Group Vars", row_number, row.get("Value Type")),
            "Group Vars",
            row_number,
        )
    for row_number, row in enumerate(intent_records(workbook, "DHCP Relays"), start=2):
        scope_type = (text(row.get("Scope Type")) or "").lower()
        if scope_type != "group":
            continue
        group = text(row.get("Scope"))
        if group not in groups:
            raise ValueError(f"DHCP Relays row {row_number}: Group {group!r} is not defined in inventory/inventory.ini")
        document = rendered.setdefault((group, "dhcp_relay"), {})
        document.setdefault("dhcp_relay", []).append(dhcp_relay_record(row, row_number))
    for group, policies in policy_vars_from_intent(cluster_file, workbook).items():
        document = rendered.setdefault((group, "policies"), {})
        merge_yaml_mapping(document, policies)
    return rendered


def device_and_vrf_intent(workbook, hostname):
    """Resolve a device's base attributes and group/device-scoped VRFs.

    A device-level VRF row augments (and overrides) the matching group default.
    A group-level ``device_vrf_loopback`` source resolves to the device column
    named ``<VRF> Loopback``, keeping one compact device row per switch.
    """
    device = next(
        (row for row in intent_records(workbook, "Devices") if text(row.get("Hostname")) == hostname),
        {},
    )
    group = text(device.get("Group"))
    rows = intent_records(workbook, "VRF")
    resolved = {}
    memberships = getattr(workbook, "compiler_group_memberships", {}).get(hostname, [group])
    for owner in memberships:
        for row in rows:
            if (text(row.get("Scope Type")) or "").lower() == "group" and text(row.get("Scope")) == owner:
                resolved.setdefault(text(row.get("VRF")), {}).update({key: value for key, value in row.items() if text(value)})
    for row in rows:
        if (text(row.get("Scope Type")) or "").lower() == "device" and text(row.get("Scope")) == hostname:
            resolved.setdefault(text(row.get("VRF")), {}).update({key: value for key, value in row.items() if text(value)})
    return device, {vrf: values for vrf, values in resolved.items() if vrf}


def vrf_catalog(workbook):
    """Return global per-VRF transport values from the compact catalog."""
    entries = {}
    for row in intent_records(workbook, "VRF Catalog"):
        name = text(row.get("VRF"))
        if not name:
            continue
        if name in entries:
            raise ValueError(f"VRF Catalog contains duplicate VRF {name!r}")
        entries[name] = row
    return entries


def intent_value(value):
    """Retain integers/bools while normalizing worksheet strings."""
    return value if isinstance(value, (int, bool)) else text(value)


def vrfs_from_intent(device, vrf_rows, catalog):
    """Build Ansible VRF data using device-specific loopback IP overrides."""
    source_values = {
        "fabric_loopback": text(device.get("Fabric Loopback")),
        "vtep_anycast": text(device.get("VTEP Anycast IP")),
    }
    rendered = {}
    for vrf, row in vrf_rows.items():
        global_vrf = catalog.get(vrf, {})
        loopback_source = text(row.get("Loopback Source"))
        loopback = (
            text(device.get(f"{vrf} Loopback")) if loopback_source == "device_vrf_loopback"
            else source_values.get(loopback_source)
        )
        entry = {}
        l3vni = global_vrf.get("L3VNI")
        if vrf != "default" and l3vni not in (None, ""):
            entry["l3vni"] = int(l3vni)
        if vrf != "default" and loopback:
            entry["lo"] = loopback
        for column, key in (("EVPN Import RTs", "route_target_import"),
                            ("EVPN Export RTs", "route_target_export")):
            targets = comma_list(row.get(column))
            if targets:
                if vrf in {"default", "mgmt"} or not l3vni:
                    raise ValueError(f"VRF {vrf!r}: {column} requires a tenant L3VNI")
                for target in targets:
                    if target == "auto":
                        continue
                    parts = target.split(":")
                    if len(parts) != 2 or not parts[1].isdigit():
                        raise ValueError(f"VRF {vrf!r}: invalid {column} value {target!r}")
                    admin, assigned = parts[0], int(parts[1])
                    if admin == "ANY" and key == "route_target_import":
                        valid = assigned <= 4294967295
                    elif admin.isdigit():
                        number = int(admin)
                        valid = number <= 4294967295 and assigned <= (4294967295 if number <= 65535 else 65535)
                    else:
                        try:
                            ipaddress.IPv4Address(admin)
                            valid = assigned <= 65535
                        except ValueError:
                            valid = False
                    if not valid:
                        raise ValueError(f"VRF {vrf!r}: invalid {column} value {target!r}")
                entry[key] = list(dict.fromkeys(targets))

        profile = text(row.get("BGP Profile"))
        network_values = []
        for source in (token.strip() for token in str(row.get("Advertise Networks From") or "").split(",")):
            if not source:
                continue
            if source in {"loopback_ip", "vrf_loopback"}:
                value = loopback
                # A role can define an optional VRF while only selected
                # devices receive its loopback.  Omit that absent network
                # instead of blocking a complete inventory render.
                if value is None:
                    continue
            else:
                value = source_values.get(source)
            if value is None and "/" in source:
                try:
                    ipaddress.ip_interface(source)
                    value = source
                except ValueError as error:
                    raise ValueError(
                        f"VRF {vrf!r}: invalid CIDR {source!r} in Advertise Networks From"
                    ) from error
            if value is None:
                raise ValueError(
                    f"VRF {vrf!r}: unsupported Advertise Networks From value {source!r}; "
                    "use a supported source name or a CIDR"
                )
            if value:
                network_values.append(value)
        if profile or network_values:
            bgp = {"asn": "{{ bgp_asn }}"}
            if profile:
                bgp["bgp_profile"] = profile
            if network_values:
                bgp["networks"] = list(dict.fromkeys(network_values))
            entry["bgp"] = bgp
        rendered[vrf] = entry
    return rendered


def device_base_from_intent(cluster_file, workbook, hostname):
    """Return standard host-vars keys sourced from Devices and Common."""
    device, vrf_rows = device_and_vrf_intent(workbook, hostname)
    base = {}
    key_map = {
        "Fabric Loopback": "lo_ip",
        "Mgmt IP": "mgmt_ip",
        "BGP ASN": "bgp_asn",
    }
    for source, target in key_map.items():
        value = intent_value(device.get(source))
        if value is not None:
            base[target] = value
    gateway = text(device.get("Mgmt Gateway"))
    if gateway:
        base["mgmt_gw"] = gateway
    state = as_boolean(device.get("VTEP Enabled"))
    anycast = text(device.get("VTEP Anycast IP"))
    if state is not None or anycast:
        base["vtep"] = {"state": state if state is not None else bool(anycast)}
        if anycast:
            base["vtep"]["vtep_anycast_ip"] = anycast

    evpn_sysmac = text(device.get("EVPN MH SysMAC"))
    evpn_df_preference = device.get("EVPN MH DF Preference")
    if evpn_sysmac or evpn_df_preference not in (None, ""):
        evpn_mh = {}
        if evpn_sysmac:
            evpn_mh["sysmac"] = evpn_sysmac
        if evpn_df_preference not in (None, ""):
            try:
                evpn_mh["df_preference"] = int(evpn_df_preference)
            except (TypeError, ValueError) as error:
                raise ValueError(
                    f"Devices: EVPN MH DF Preference for {hostname!r} must be an integer"
                ) from error
        base["evpn_mh"] = evpn_mh

    qos_roce_state = as_boolean(device.get("QoS RoCE State"))
    qos_roce_mode = text(device.get("QoS RoCE Mode"))
    if qos_roce_state is not None or qos_roce_mode:
        qos_roce = {"state": qos_roce_state if qos_roce_state is not None else bool(qos_roce_mode)}
        if qos_roce_mode:
            qos_roce["roce"] = {"mode": qos_roce_mode}
        base["qos_roce"] = qos_roce

    stp_state = as_boolean(device.get("STP State"))
    stp_priority = device.get("STP Priority")
    if stp_state is not None or stp_priority not in (None, ""):
        global_commons = group_vars_from_intent(cluster_file, workbook).get(("all", "commons"), {})
        stp = dict(global_commons.get("stp", {}))
        if stp_state is not None:
            stp["state"] = stp_state
        if stp_priority not in (None, ""):
            try:
                stp["priority"] = int(stp_priority)
            except (TypeError, ValueError) as error:
                raise ValueError(f"Devices: STP Priority for {hostname!r} must be an integer") from error
        base["stp"] = stp

    vlan_templates = text(device.get("VLAN Templates Override"))
    if vlan_templates:
        base["vlan_templates"] = [
            template.strip() for template in vlan_templates.split(",") if template.strip()
        ]
    return base, vrfs_from_intent(device, vrf_rows, vrf_catalog(workbook))


def preview_host_vars_from_intent(cluster_file, workbook_path, hostname, workbook=None):
    """Render one host-vars YAML document solely from the Intent workbook.

    This is deliberately a read-only preview: host_vars are not used as input
    and no inventory file is changed.  The Interface Intent sheet supplies the
    P2P-to-Cumulus interface mapping, while P2P Intent supplies the
    link-level profile, description, bond, and LACP values.
    """
    cluster = read_cluster(cluster_file)
    include_peer_port = as_boolean(
        (cluster.get("defaults", {}) or {}).get("description_include_peer_port")
    )
    if include_peer_port is None:
        include_peer_port = True
    if not workbook_path.is_file():
        raise FileNotFoundError(f"Inventory Input workbook not found: {workbook_path}")

    workbook = workbook if workbook is not None else openpyxl.load_workbook(workbook_path, read_only=True, data_only=True)
    missing_sheets = {P2P_INTENT_SHEET, INTERFACE_INTENT_SHEET} - set(workbook.sheetnames)
    if missing_sheets:
        raise ValueError(f"Inventory Input workbook is missing sheets: {sorted(missing_sheets)}")
    mlag_by_device = mlag_intent_by_device(workbook)
    device, _ = device_and_vrf_intent(workbook, hostname)
    device_base, vrfs_by_name = device_base_from_intent(cluster_file, workbook, hostname)

    interface_sheet = workbook[INTERFACE_INTENT_SHEET]
    interface_headers = {cell: index for index, cell in enumerate(next(interface_sheet.iter_rows(values_only=True)))}
    required_interface = {
        "Managed Device", "Cumulus Parent Interface", "Member Source Ports", "Suggested Breakout", "Breakout",
    }
    missing = required_interface - set(interface_headers)
    if missing:
        raise ValueError(f"Interface Intent is missing columns: {sorted(missing)}")

    source_interfaces = {}
    parent_breakouts = {}
    for row_number, row in enumerate(interface_sheet.iter_rows(min_row=2, values_only=True), start=2):
        if row[interface_headers["Managed Device"]] != hostname:
            continue
        parent_expression = text(row[interface_headers["Cumulus Parent Interface"]])
        members = text(row[interface_headers["Member Source Ports"]])
        # A manual Breakout cell is an explicit override.  Otherwise use the
        # deterministic x2/x4 suggestion generated from the P2P port shape.
        breakout = normalize_breakout(row[interface_headers["Breakout"]]) or normalize_breakout(
            row[interface_headers["Suggested Breakout"]]
        )
        parents = expand_parent_interfaces(parent_expression, row_number)
        if not parents or not members:
            continue
        if breakout:
            for parent in parents:
                parent_breakouts[parent] = breakout
        source_interfaces.update(source_port_mappings(parents, members, breakout, row_number, parent_expression))

    link_sheet = workbook[P2P_INTENT_SHEET]
    link_headers = {cell: index for index, cell in enumerate(next(link_sheet.iter_rows(values_only=True)))}
    required_link = {
        "A Device", "A Port", "Z Device", "Z Port", "A Bond", "A MLAG", "Z Bond", "Z MLAG", "Port Profile",
        "A EVPN MH ID", "Z EVPN MH ID", "LACP", "LACP Bypass",
    }
    missing = required_link - set(link_headers)
    if missing:
        raise ValueError(f"{P2P_INTENT_SHEET} is missing columns: {sorted(missing)}")

    interface_values = {}
    bond_values = {}
    generated_profiles = {}
    warnings = []
    unresolved = []
    for source_row, row in enumerate(link_sheet.iter_rows(min_row=2, values_only=True), start=2):
        source_port, peer_device, peer_port, local_side = link_endpoints_for_host(row, link_headers, hostname)
        if not source_port:
            continue
        # A BorderLeaf ``1/N`` label identifies front-panel port N (not a
        # breakout lane).  Older auto-generated Interface Intent rows grouped
        # these under swp1, so resolve the well-defined device convention
        # directly while retaining Interface Intent for every other platform.
        if is_management_port(source_port):
            continue
        direct_interface = direct_interface_fallback(source_port) if is_border_leaf(device) else None
        mapping = {"parent": direct_interface, "breakout": None} if direct_interface else source_interfaces.get(source_port)
        if not mapping:
            inferred_interface = direct_interface_fallback(source_port)
            if not inferred_interface:
                unresolved.append(f"row {source_row}: no Interface Intent mapping for source port {source_port!r}")
                continue
            mapping = {"parent": inferred_interface, "breakout": None}
            warnings.append(
                f"row {source_row}: using inferred direct interface {inferred_interface} for source port {source_port!r}; "
                "add an Interface Intent row to make the mapping explicit"
            )
        interface = mapping["parent"]
        if mapping["breakout"]:
            interface = breakout_member_interface(interface, source_port, mapping["breakout"])
        if not interface:
            unresolved.append(f"row {source_row}: cannot derive breakout member for source port {source_port!r}")
            continue

        bond_column = f"{local_side} Bond"
        mlag_column = f"{local_side} MLAG"
        evpn_mh_column = f"{local_side} EVPN MH ID"
        try:
            bond, mlag_id = resolve_bond_intent(
                intent_cell(row, link_headers, bond_column),
                intent_cell(row, link_headers, mlag_column),
                interface,
                mapping["breakout"],
            )
            bond, evpn_mh_id = resolve_evpn_mh_intent(
                bond,
                intent_cell(row, link_headers, evpn_mh_column),
                interface,
                mapping["breakout"],
            )
            if mlag_id is not None and evpn_mh_id is not None:
                raise ValueError("MLAG and EVPN MH ID cannot both be set on the same link endpoint")
        except ValueError as error:
            unresolved.append(f"row {source_row}: {error}")
            continue
        raw_port_profile = intent_cell(row, link_headers, "Port Profile")
        try:
            port_profile, generated_profile = generated_port_profile(raw_port_profile)
        except ValueError as error:
            unresolved.append(f"row {source_row}: {error}")
            continue
        if generated_profile:
            existing = generated_profiles.setdefault(port_profile, generated_profile)
            if existing != generated_profile:
                unresolved.append(f"row {source_row}: generated profile {port_profile} has conflicting definitions")
                continue
        values = {
            "description": intent_description(None, peer_device, peer_port, include_peer_port),
            # A bond represents the peer device rather than an individual
            # member link; keep its conventional description port-agnostic.
            "bond_description": f"to_{peer_device}" if peer_device else None,
            "port_profile": port_profile,
            "bond": bond,
            "mlag_id": mlag_id,
            "evpn_mh_id": evpn_mh_id,
            "lacp": text(intent_cell(row, link_headers, "LACP")),
            "lacp_bypass": as_boolean(intent_cell(row, link_headers, "LACP Bypass")),
        }
        interface_values.setdefault(interface, []).append(values)
        if values["bond"]:
            bond_values.setdefault(values["bond"], []).append((interface, values))

    if not interface_values:
        warnings.append(f"No {P2P_INTENT_SHEET} records found for {hostname}; rendered base host vars without interfaces")

    rendered_interfaces = {}
    for parent, breakout in sorted(parent_breakouts.items(), key=lambda item: interface_sort_key(item[0])):
        rendered_interfaces[parent] = {"breakout": intent_breakout_to_hostvar(breakout)}
    for interface, values in sorted(interface_values.items(), key=lambda item: interface_sort_key(item[0])):
        rendered = {}
        description = prefer_value([value["description"] for value in values], f"description on {interface}", warnings)
        bond = prefer_value([value["bond"] for value in values], f"bond on {interface}", warnings)
        profile = prefer_value([value["port_profile"] for value in values], f"profile on {interface}", warnings)
        if description:
            rendered["description"] = description
        # A port profile belongs on the bond when the interface is a member.
        if profile and not bond:
            rendered["sw_port_profile"] = profile
        if rendered:
            rendered_interfaces.setdefault(interface, {}).update(rendered)

    rendered_bonds = {}
    for bond, members_and_values in sorted(bond_values.items(), key=lambda item: bond_sort_key(item[0])):
        members = sorted(dict.fromkeys(member for member, _ in members_and_values), key=interface_sort_key)
        values = [item[1] for item in members_and_values]
        rendered = {"bond_members": members}
        description = prefer_value([value["bond_description"] for value in values], f"description on {bond}", warnings)
        mode = prefer_value([value["lacp"] for value in values], f"LACP mode on {bond}", warnings)
        profile = prefer_value([value["port_profile"] for value in values], f"profile on {bond}", warnings)
        evpn_mh_id = prefer_value([value["evpn_mh_id"] for value in values], f"EVPN MH ID on {bond}", warnings)
        mlag_id = prefer_value([value["mlag_id"] for value in values], f"MLAG ID on {bond}", warnings)
        lacp_bypass = prefer_value([value["lacp_bypass"] for value in values], f"LACP bypass on {bond}", warnings)
        if mode:
            rendered["mode"] = mode
        if description:
            rendered["description"] = description
        if profile:
            rendered["sw_port_profile"] = profile
        if evpn_mh_id:
            rendered["evpn_mh_id"] = evpn_mh_id
        if mlag_id is not None:
            rendered["mlag_id"] = mlag_id
        if lacp_bypass is not None:
            rendered["lacp_bypass"] = lacp_bypass
        rendered_bonds[bond] = rendered

    preview = {"h_name": hostname}
    preview.update(device_base)
    if hostname in mlag_by_device:
        preview["mlag"] = {
            key: value for key, value in mlag_by_device[hostname].items() if key != "peer_device"
        }
    if vrfs_by_name:
        preview["vrfs"] = vrfs_by_name
    preview["interfaces"] = rendered_interfaces
    if rendered_bonds:
        preview["bonds"] = rendered_bonds
    relays = dhcp_relays_for_host(workbook, hostname)
    if relays:
        preview["dhcp_relay"] = relays
    # Scoped BGP Peer rows are structured intent, but compile to the same
    # narrow host-level overlay needed for device-specific neighbor sets.
    merge_yaml_mapping(preview, bgp_peer_overrides_from_intent(workbook, hostname))
    # Host Vars is intentionally applied last: it is the narrowest scope and
    # therefore the explicit exception to values generated from typed Intent.
    merge_yaml_mapping(preview, host_var_overrides_from_intent(workbook, hostname))
    return preview, generated_profiles, unresolved, warnings


def default_render_root(cluster_file):
    """Return the generated-inventory tree, separate from the source inventory."""
    return cluster_file.parent.parent / "tools" / "output"


def vxlan_int_from_catalog(workbook):
    """Build the global VRF-to-L3VNI-VLAN mapping consumed by routing_configs.j2."""
    mapping = {}
    for vrf, values in vrf_catalog(workbook).items():
        vlan = values.get("VXLAN Interface")
        if vlan in (None, ""):
            continue
        try:
            mapping[vrf] = int(vlan)
        except (TypeError, ValueError) as error:
            raise ValueError(f"VRF Catalog: VXLAN Interface for {vrf!r} must be an integer") from error
    return mapping


def vlan_profiles_from_intent(workbook):
    """Build the global VLAN profile model from the editable VLAN Intent sheet.

    The worksheet intentionally keeps one VLAN per row.  Profile-level VRR
    state is repeated on each row so a profile remains easy to edit in Excel
    without introducing a second dependent worksheet.
    """
    rows = intent_records(workbook, "VLAN")
    profiles = {}
    field_map = {
        "Description": ("description", text),
        "L2VNI": ("l2vni", lambda value: int(value)),
        "VRF": ("vrf", text),
        "VRR VIP": ("vrr_vip", text),
        "Even IP": ("even_ip", text),
        "Odd IP": ("odd_ip", text),
        "VRR VMAC": ("vrr_vmac", text),
        "IP": ("ip", text),
        "IPv6": ("ipv6", as_boolean),
        "VRR VIP6": ("vrr_vip6", text),
        "Even IP6": ("even_ip6", text),
        "Odd IP6": ("odd_ip6", text),
    }

    for row_number, row in enumerate(rows, start=2):
        scope_type = (text(row.get("Scope Type")) or "global").lower()
        if scope_type != "global":
            continue
        profile_name = text(row.get("VLAN Template"))
        vlan_id = row.get("VLAN ID")
        if not profile_name and vlan_id in (None, ""):
            continue
        if not profile_name or vlan_id in (None, ""):
            raise ValueError(f"VLAN Intent row {row_number}: VLAN Template and VLAN ID are both required")
        try:
            vlan_id = int(vlan_id)
        except (TypeError, ValueError) as error:
            raise ValueError(f"VLAN Intent row {row_number}: VLAN ID must be an integer") from error
        if not 1 <= vlan_id <= 4094:
            raise ValueError(f"VLAN Intent row {row_number}: VLAN ID must be 1-4094")

        vrr_state = as_boolean(row.get("VRR State"))
        if not isinstance(vrr_state, bool):
            raise ValueError(f"VLAN Intent row {row_number}: VRR State must be TRUE or FALSE")
        profile = profiles.setdefault(profile_name, {"vrr": {"state": vrr_state}, "vlans": {}})
        if profile["vrr"]["state"] != vrr_state:
            raise ValueError(f"VLAN Intent: inconsistent VRR State for template {profile_name!r}")
        if vlan_id in profile["vlans"]:
            raise ValueError(f"VLAN Intent: duplicate VLAN {vlan_id} in template {profile_name!r}")

        rendered = {}
        for column, (key, converter) in field_map.items():
            value = row.get(column)
            if value in (None, ""):
                continue
            try:
                value = converter(value)
            except (TypeError, ValueError) as error:
                raise ValueError(f"VLAN Intent row {row_number}: {column} has an invalid value {value!r}") from error
            if value is not None:
                rendered[key] = value
        ipv6_nd = text(row.get("IPv6 ND JSON"))
        if ipv6_nd:
            try:
                rendered["ipv6_nd"] = json.loads(ipv6_nd)
            except json.JSONDecodeError as error:
                raise ValueError(f"VLAN Intent row {row_number}: IPv6 ND JSON must be valid JSON") from error
        profile["vlans"][vlan_id] = rendered

    if not profiles:
        raise ValueError("VLAN Intent has no global VLAN rows; cannot generate vlan_profiles.yaml")
    return profiles


def optional_boolean(row, column, row_number, sheet_name):
    """Return an optional Boolean cell, rejecting ambiguous text values."""
    value = row.get(column)
    if value in (None, ""):
        return None
    value = as_boolean(value)
    if not isinstance(value, bool):
        raise ValueError(f"{sheet_name} row {row_number}: {column} must be TRUE or FALSE")
    return value


def comma_list(value):
    """Convert an Excel comma-separated value into a stable YAML list."""
    return [item.strip() for item in re.split(r"[,\n\r]+", str(value or "")) if item and item.strip()]


def split_outside_brackets(value):
    """Split a comma-separated value without splitting bracket range members."""
    items, current, depth = [], [], 0
    for character in str(value or ""):
        if character == "[":
            depth += 1
        elif character == "]":
            depth -= 1
            if depth < 0:
                raise ValueError("unexpected closing bracket")
        if character == "," and depth == 0:
            item = "".join(current).strip()
            if item:
                items.append(item)
            current = []
            continue
        current.append(character)
    if depth:
        raise ValueError("unclosed bracket")
    item = "".join(current).strip()
    if item:
        items.append(item)
    return items


def expand_bgp_peer_expression(value, row_number):
    """Expand compact numeric bracket ranges in a BGP Peer cell.

    ``swp[1-20]s[0-1]`` becomes 40 ports from ``swp1s0`` to ``swp20s1``.
    Multiple expressions can be comma-separated, and each bracket accepts
    individual numbers or ascending ranges, for example ``swp[1-3,7]s[0-1]``.
    """
    try:
        expressions = split_outside_brackets(value)
    except ValueError as error:
        raise ValueError(
            f"BGP Peer row {row_number}: invalid Peer range {value!r}: {error}. "
            "Use comma-separated peers or numeric brackets such as swp[1-20]s[0-1]"
        ) from error
    peers = []
    for expression in expressions:
        parts, choices, position = [], [], 0
        expanded_count = 1
        for match in re.finditer(r"\[([^\[\]]*)\]", expression):
            if "]" in expression[position:match.start()]:
                raise ValueError(f"BGP Peer row {row_number}: invalid Peer range {expression!r}")
            parts.append(expression[position:match.start()])
            members = []
            for member in match.group(1).split(","):
                member = member.strip()
                range_match = re.fullmatch(r"(\d+)-(\d+)", member)
                if range_match:
                    first, last = (int(number) for number in range_match.groups())
                    if first > last:
                        raise ValueError(f"BGP Peer row {row_number}: Peer range {member!r} must be ascending")
                    if len(members) + last - first + 1 > 4096:
                        raise ValueError(f"BGP Peer row {row_number}: too many expanded peers")
                    members.extend(str(number) for number in range(first, last + 1))
                elif re.fullmatch(r"\d+", member):
                    members.append(member)
                else:
                    raise ValueError(
                        f"BGP Peer row {row_number}: bracket member {member!r} must be a number or numeric range"
                    )
            if not members:
                raise ValueError(f"BGP Peer row {row_number}: empty Peer bracket range in {expression!r}")
            expanded_count *= len(members)
            if len(peers) + expanded_count > 4096:
                raise ValueError(f"BGP Peer row {row_number}: too many expanded peers")
            choices.append(members)
            position = match.end()
        if "]" in expression[position:] or "[" in expression[position:]:
            raise ValueError(f"BGP Peer row {row_number}: invalid Peer range {expression!r}")
        parts.append(expression[position:])
        if not choices:
            peers.append(expression)
            continue
        for selection in itertools.product(*choices):
            peer = "".join(part + (selection[index] if index < len(selection) else "") for index, part in enumerate(parts))
            peers.append(peer)
    return peers


def is_ip_address(value):
    try:
        ipaddress.ip_address(str(value))
        return True
    except ValueError:
        return False


def bgp_profiles_from_intent(workbook):
    """Build bgp_profiles.yaml from profile-level and peer-group-level sheets."""
    profile_rows = intent_records(workbook, "BGP")
    peer_rows = intent_records(workbook, "BGP Peer")
    profiles = {}
    af_fields = {
        "ipv4_unicast_af": {
            "IPv4 Connected": "redistribute_connected_routes", "IPv4 Static": "redistribute_static_routes",
            "IPv4 Type5": "export_to_evpn_type5", "IPv4 Default": "export_to_evpn_default",
        },
        "ipv6_unicast_af": {
            "IPv6 Connected": "redistribute_connected_routes", "IPv6 Static": "redistribute_static_routes",
            "IPv6 Type5": "export_to_evpn_type5", "IPv6 Default": "export_to_evpn_default",
        },
    }
    if profile_rows:
        required = {"BGP Profile", "EVPN AF"}
        missing = required - set(profile_rows[0])
        if missing:
            raise ValueError(f"BGP Intent is missing columns: {sorted(missing)}")
    for row_number, row in enumerate(profile_rows, start=2):
        name = text(row.get("BGP Profile"))
        if not name:
            continue
        if name in profiles:
            raise ValueError(f"BGP Intent row {row_number}: duplicate BGP Profile {name!r}")
        profile = {}
        for af_name, columns in af_fields.items():
            af = {}
            for column, key in columns.items():
                value = optional_boolean(row, column, row_number, "BGP Intent")
                if value is not None:
                    af[key] = value
            if af:
                profile[af_name] = af
        evpn = optional_boolean(row, "EVPN AF", row_number, "BGP Intent")
        if evpn is not None:
            profile["l2vpn_evpn_af"] = {"enable_evpn": evpn}
        for column, af_name in (("IPv4 Type5 Route Map", "ipv4_unicast_af"),
                                ("IPv6 Type5 Route Map", "ipv6_unicast_af")):
            export_map = text(row.get(column))
            if export_map:
                af = profile.setdefault(af_name, {})
                if not af.get("export_to_evpn_type5"):
                    raise ValueError(f"BGP Intent row {row_number}: {column} requires Type5 enabled")
                af["export_to_evpn_route_map"] = export_map
        import_vrfs = comma_list(row.get("Import From VRFs"))
        import_map = text(row.get("Import Route Map"))
        if import_vrfs or import_map:
            import_af = (text(row.get("Import AF")) or "ipv4-unicast").replace("_", "-").lower()
            af_name = {"ipv4-unicast": "ipv4_unicast_af", "ipv6-unicast": "ipv6_unicast_af"}.get(import_af)
            if not af_name:
                raise ValueError(f"BGP Intent row {row_number}: Import AF must be ipv4-unicast or ipv6-unicast")
            route_import = {}
            if import_vrfs:
                route_import["from_vrf"] = import_vrfs
            if import_map:
                route_import["route_map"] = import_map
            profile.setdefault(af_name, {})["route_import"] = route_import
        profiles[name] = profile
    if not profiles:
        raise ValueError("BGP Intent has no BGP Profile rows; cannot generate bgp_profiles.yaml")

    if peer_rows:
        peer_headers = {"BGP Profile", "Peer Group", "Peer", "Peer Type", "BFD Profile", "Enable BFD", "Peer EVPN", "Enable IPv4", "Enable IPv6", "Outbound Policy", "Policy AF", "Password", "Soft Reconfiguration", "Weight", "Policy Direction", "Policy Name"}
        missing = peer_headers - set(peer_rows[0])
        if missing:
            raise ValueError(f"BGP Peer Intent is missing columns: {sorted(missing)}")
    peers_by_group = {}
    for row_number, row in enumerate(peer_rows, start=2):
        name, group_name, peer = text(row.get("BGP Profile")), text(row.get("Peer Group")), text(row.get("Peer"))
        # Scoped entries are rendered into the selected host_vars rather than
        # the reusable profile.  A profile must remain free of device-specific
        # neighbor addresses, otherwise every consumer inherits them.
        if text(row.get("Scope Type")) or text(row.get("Scope")) or text(row.get("VRF")):
            continue
        if not name and not group_name and not peer:
            continue
        if not name or not group_name:
            raise ValueError(f"BGP Peer Intent row {row_number}: BGP Profile and Peer Group are both required")
        if name not in profiles:
            raise ValueError(f"BGP Peer Intent row {row_number}: BGP Profile {name!r} is not defined")
        group = profiles[name].setdefault("peer_groups", {}).setdefault(group_name, {})

        group_values = {}
        for column, key in (("Peer Group Description", "description"), ("Peer Type", "peer_type")):
            value = text(row.get(column))
            if value:
                group_values[key] = value
        bfd_profile = text(row.get("BFD Profile"))
        if bfd_profile:
            group_values["bfd"] = {"profile": bfd_profile}
        enable_bfd = optional_boolean(row, "Enable BFD", row_number, "BGP Peer Intent")
        if enable_bfd is not None and not bfd_profile:
            group_values["enable_bfd"] = enable_bfd
        for column, key in (("Peer EVPN", "enable_evpn"), ("Enable IPv4", "enable_ipv4"), ("Enable IPv6", "enable_ipv6")):
            value = optional_boolean(row, column, row_number, "BGP Peer Intent")
            if value is not None:
                group_values[key] = value
        inbound, outbound, policy_af = text(row.get("Inbound Policy")), text(row.get("Outbound Policy")), text(row.get("Policy AF"))
        if inbound or outbound:
            group_values["policy"] = {}
            if inbound:
                group_values["policy"]["inbound"] = inbound
            if outbound:
                group_values["policy"]["outbound"] = outbound
            if policy_af:
                group_values["policy"]["address_family"] = policy_af
        for key, value in group_values.items():
            if key in group and group[key] != value:
                raise ValueError(f"BGP Peer Intent row {row_number}: conflicting {key} for {name!r}/{group_name!r}")
            group[key] = value

        attributes = {}
        password = text(row.get("Password"))
        if password:
            attributes["password"] = password
        soft_reconfiguration = optional_boolean(row, "Soft Reconfiguration", row_number, "BGP Peer Intent")
        if soft_reconfiguration is not None:
            attributes["soft_reconfiguration"] = soft_reconfiguration
        weight = row.get("Weight")
        if weight not in (None, ""):
            try:
                attributes["weight"] = int(weight)
            except (TypeError, ValueError) as error:
                raise ValueError(f"BGP Peer Intent row {row_number}: Weight must be an integer") from error
        direction, policy_name = text(row.get("Policy Direction")), text(row.get("Policy Name"))
        if direction or policy_name:
            if not direction or not policy_name:
                raise ValueError(f"BGP Peer Intent row {row_number}: Policy Direction and Policy Name must be set together")
            attributes["policy"] = {"direction": direction, "name": policy_name}
        if not peer:
            if attributes:
                raise ValueError(f"BGP Peer Intent row {row_number}: per-peer attributes require a Peer value")
            continue
        for expanded_peer in expand_bgp_peer_expression(peer, row_number):
            # Each expansion must own its attributes.  Apart from preventing a
            # later mutation from leaking across peers, this avoids YAML aliases
            # when a compact range has identical per-peer policy attributes.
            peers_by_group.setdefault((name, group_name), []).append((expanded_peer, copy.deepcopy(attributes)))

    for (name, group_name), peers in peers_by_group.items():
        group = profiles[name]["peer_groups"][group_name]
        peer_names = [peer for peer, _ in peers]
        if len(set(peer_names)) != len(peer_names):
            raise ValueError(f"BGP Peer Intent: duplicate peer in {name!r}/{group_name!r}")
        use_mapping = any(is_ip_address(peer) or attributes for peer, attributes in peers)
        group["peers"] = ({peer: attributes for peer, attributes in peers} if use_mapping else peer_names)
    return profiles


def bgp_peer_overrides_from_intent(workbook, hostname):
    """Build device/group-scoped BGP peer-groups for one generated host_vars.

    Blank Scope fields preserve the historical profile-global BGP Peer rows.
    Scoped rows are intentionally emitted at the host level so a shared BGP
    profile can have a different neighbor set per Border Leaf.
    """
    device, _ = device_and_vrf_intent(workbook, hostname)
    device_group = text(device.get("Group"))
    overrides = {}
    memberships = getattr(workbook, "compiler_group_memberships", {}).get(hostname, [device_group])
    numbered = list(enumerate(intent_records(workbook, "BGP Peer"), start=2))
    def priority(item):
        row = item[1]
        if (text(row.get("Scope Type")) or "").lower() == "device":
            return len(memberships) + 1
        scope = text(row.get("Scope"))
        return memberships.index(scope) if scope in memberships else -1
    for row_number, row in sorted(numbered, key=priority):
        scope_type = (text(row.get("Scope Type")) or "").lower()
        scope, vrf = text(row.get("Scope")), text(row.get("VRF"))
        if not (scope_type or scope or vrf):
            continue
        if scope_type not in {"device", "group"} or not scope or not vrf:
            raise ValueError(
                f"BGP Peer row {row_number}: scoped peer rows require Scope Type (device or group), Scope, and VRF"
            )
        if scope_type == "device" and scope != hostname:
            continue
        if scope_type == "group" and scope not in memberships:
            continue
        profile, group_name, peer = text(row.get("BGP Profile")), text(row.get("Peer Group")), text(row.get("Peer"))
        if not profile or not group_name:
            raise ValueError(f"BGP Peer row {row_number}: BGP Profile and Peer Group are required")

        group_values = {}
        for column, key in (("Peer Group Description", "description"), ("Peer Type", "peer_type")):
            value = text(row.get(column))
            if value:
                group_values[key] = value
        bfd_profile = text(row.get("BFD Profile"))
        if bfd_profile:
            group_values["bfd"] = {"profile": bfd_profile}
        enable_bfd = optional_boolean(row, "Enable BFD", row_number, "BGP Peer")
        if enable_bfd is not None and not bfd_profile:
            group_values["enable_bfd"] = enable_bfd
        for column, key in (("Peer EVPN", "enable_evpn"), ("Enable IPv4", "enable_ipv4"), ("Enable IPv6", "enable_ipv6")):
            value = optional_boolean(row, column, row_number, "BGP Peer")
            if value is not None:
                group_values[key] = value
        inbound, outbound, policy_af = text(row.get("Inbound Policy")), text(row.get("Outbound Policy")), text(row.get("Policy AF"))
        if inbound or outbound:
            group_values["policy"] = {"address_family": policy_af or "ipv4-unicast"}
            if inbound:
                group_values["policy"]["inbound"] = inbound
            if outbound:
                group_values["policy"]["outbound"] = outbound

        bgp = overrides.setdefault(vrf, {"bgp": {}})["bgp"]
        current_profile = bgp.setdefault("bgp_profile", profile)
        if current_profile != profile:
            raise ValueError(f"BGP Peer row {row_number}: conflicting BGP Profile for {hostname}/{vrf}")
        group = bgp.setdefault("peer_groups", {}).setdefault(group_name, {})
        merge_yaml_mapping(group, group_values)

        attributes = {}
        password = text(row.get("Password"))
        if password:
            attributes["password"] = password
        soft_reconfiguration = optional_boolean(row, "Soft Reconfiguration", row_number, "BGP Peer")
        if soft_reconfiguration is not None:
            attributes["soft_reconfiguration"] = soft_reconfiguration
        weight = row.get("Weight")
        if weight not in (None, ""):
            try:
                attributes["weight"] = int(weight)
            except (TypeError, ValueError) as error:
                raise ValueError(f"BGP Peer row {row_number}: Weight must be an integer") from error
        direction, policy_name = text(row.get("Policy Direction")), text(row.get("Policy Name"))
        if direction or policy_name:
            if not direction or not policy_name:
                raise ValueError(f"BGP Peer row {row_number}: Policy Direction and Policy Name must be set together")
            attributes["policy"] = {"direction": direction, "name": policy_name}
        if not peer:
            if attributes:
                raise ValueError(f"BGP Peer row {row_number}: per-peer attributes require a Peer value")
            continue
        peers = group.setdefault("peers", {})
        for expanded_peer in expand_bgp_peer_expression(peer, row_number):
            if expanded_peer in peers and peers[expanded_peer] != attributes:
                raise ValueError(f"BGP Peer row {row_number}: conflicting peer attributes for {expanded_peer!r}")
            peers[expanded_peer] = copy.deepcopy(attributes)
    return {"vrfs": overrides} if overrides else {}


def json_value(row, row_number, sheet_name):
    """Read an optional JSON value without constraining its JSON type."""
    raw = text(row.get("Options JSON"))
    if not raw:
        return None
    try:
        return json.loads(raw)
    except json.JSONDecodeError as error:
        raise ValueError(f"{sheet_name} row {row_number}: Options JSON must be valid JSON") from error


def json_options(row, row_number, sheet_name):
    """Read the optional JSON object required by structured intent fields."""
    value = json_value(row, row_number, sheet_name)
    if value is None:
        return None
    if not isinstance(value, dict):
        raise ValueError(f"{sheet_name} row {row_number}: Options JSON must be a JSON object")
    return value


def common_value(value):
    """Keep scalar Excel values, splitting a comma-delimited string into a list."""
    if isinstance(value, (bool, int, float)):
        return value
    value = text(value)
    if value is None:
        return None
    values = [part.strip() for part in value.split(",") if part.strip()]
    return values if len(values) > 1 else value


def set_common_key(mapping, key_path, value, row_number):
    """Set a dot-delimited Common Name key, rejecting ambiguous conflicts."""
    keys = [key.strip() for key in str(key_path).split(".") if key.strip()]
    if not keys:
        raise ValueError(f"Common row {row_number}: Name is required")
    current = mapping
    for key in keys[:-1]:
        existing = current.get(key)
        if existing is None:
            current[key] = {}
        elif not isinstance(existing, dict):
            raise ValueError(f"Common row {row_number}: cannot nest under scalar key {key!r}")
        current = current[key]
    final_key = keys[-1]
    if final_key in current and current[final_key] != value:
        raise ValueError(f"Common row {row_number}: conflicting value for {key_path!r}")
    current[final_key] = value


def common_from_intent(workbook):
    """Build commons.yaml from a compact, extensible Common worksheet."""
    rows = intent_records(workbook, "Common")
    if not rows:
        raise ValueError("Common has no rows; cannot generate commons.yaml")
    dns_servers, dns_search, ntp_servers = [], [], []
    dns_vrf = ntp_vrf = ntp_timezone = ntp_src_port = None
    syslog_servers, bfd_profiles = {}, {}
    bfd_offload = stp_state = stp_priority = None
    bgp_graceful_restart = ipv6_nd_defaults = None
    ssh_vrf = None
    custom = {}

    def set_once(current, value, label, row_number):
        if value is None:
            return current
        if current is not None and current != value:
            raise ValueError(f"Common row {row_number}: conflicting {label} value")
        return value

    for row_number, row in enumerate(rows, start=2):
        type_name = text(row.get("Type"))
        kind = (type_name or "").lower()
        if not type_name:
            continue
        name, value, vrf = text(row.get("Name")), row.get("Value"), text(row.get("VRF"))
        port, protocol = row.get("Port"), text(row.get("Protocol"))
        raw_options = json_value(row, row_number, "Common")
        options = raw_options if isinstance(raw_options, dict) else None
        object_option_types = {
            "syslog server", "bfd profile", "bgp graceful restart", "ipv6 nd defaults",
        }
        if kind in object_option_types and raw_options is not None and options is None:
            raise ValueError(f"Common row {row_number}: Options JSON must be a JSON object for Type {type_name!r}")
        if kind == "dns server":
            server = text(value)
            if not server:
                raise ValueError(f"Common row {row_number}: DNS Server requires Value")
            dns_servers.append(server)
            dns_vrf = set_once(dns_vrf, vrf, "DNS VRF", row_number)
        elif kind == "dns search":
            search = text(value)
            if not search:
                raise ValueError(f"Common row {row_number}: DNS Search requires Value")
            dns_search.append(search)
        elif kind == "ntp timezone":
            ntp_timezone = set_once(ntp_timezone, text(value), "NTP timezone", row_number)
        elif kind == "ntp server":
            server = text(value)
            if not server:
                raise ValueError(f"Common row {row_number}: NTP Server requires Value")
            ntp_servers.append(server)
            ntp_vrf = set_once(ntp_vrf, vrf, "NTP VRF", row_number)
        elif kind == "ntp source port":
            ntp_src_port = set_once(ntp_src_port, text(value), "NTP source port", row_number)
        elif kind == "syslog server":
            server = text(value)
            if not server:
                raise ValueError(f"Common row {row_number}: Syslog Server requires Value")
            config = {}
            if vrf:
                config["vrf"] = vrf
            if port not in (None, ""):
                try:
                    config["port"] = int(port)
                except (TypeError, ValueError) as error:
                    raise ValueError(f"Common row {row_number}: Syslog Port must be an integer") from error
            if protocol:
                config["protocol"] = protocol
            if options:
                config.update(options)
            if server in syslog_servers and syslog_servers[server] != config:
                raise ValueError(f"Common row {row_number}: conflicting Syslog Server {server!r}")
            syslog_servers[server] = config
        elif kind == "bfd offload":
            setting = as_boolean(value)
            if not isinstance(setting, bool):
                raise ValueError(f"Common row {row_number}: BFD Offload Value must be TRUE or FALSE")
            bfd_offload = set_once(bfd_offload, setting, "BFD offload", row_number)
        elif kind == "stp state":
            setting = as_boolean(value)
            if not isinstance(setting, bool):
                raise ValueError(f"Common row {row_number}: STP State Value must be TRUE or FALSE")
            stp_state = set_once(stp_state, setting, "STP state", row_number)
        elif kind == "stp priority":
            try:
                priority = int(value)
            except (TypeError, ValueError) as error:
                raise ValueError(f"Common row {row_number}: STP Priority Value must be an integer") from error
            stp_priority = set_once(stp_priority, priority, "STP priority", row_number)
        elif kind == "bfd profile":
            if not name or not options:
                raise ValueError(f"Common row {row_number}: BFD Profile requires Name and Options JSON")
            if name in bfd_profiles and bfd_profiles[name] != options:
                raise ValueError(f"Common row {row_number}: conflicting BFD Profile {name!r}")
            bfd_profiles[name] = options
        elif kind == "bgp graceful restart":
            if not options:
                raise ValueError(f"Common row {row_number}: BGP Graceful Restart requires Options JSON")
            bgp_graceful_restart = set_once(bgp_graceful_restart, options, "BGP graceful restart", row_number)
        elif kind == "ipv6 nd defaults":
            if not options:
                raise ValueError(f"Common row {row_number}: IPv6 ND Defaults requires Options JSON")
            ipv6_nd_defaults = set_once(ipv6_nd_defaults, options, "IPv6 ND defaults", row_number)
        elif kind == "ssh vrf":
            ssh_vrf = set_once(ssh_vrf, text(value), "SSH VRF", row_number)
        elif kind == "custom json":
            if not name or raw_options is None:
                raise ValueError(f"Common row {row_number}: Custom JSON requires Name and Options JSON")
            if name in custom and custom[name] != raw_options:
                raise ValueError(f"Common row {row_number}: conflicting Custom JSON key {name!r}")
            custom[name] = raw_options
        else:
            # Generic extensible Common record. Type is the top-level YAML key;
            # Name is a (possibly dot-delimited) child key. Options JSON takes
            # precedence and can supply any complete JSON value.
            generic = custom.setdefault(type_name, {}) if name else custom
            generic_value = raw_options if raw_options is not None else common_value(value)
            if generic_value is None:
                raise ValueError(
                    f"Common row {row_number}: custom Type {type_name!r} requires Value or Options JSON"
                )
            if name:
                if not isinstance(generic, dict):
                    raise ValueError(f"Common row {row_number}: custom Type {type_name!r} is already a scalar")
                set_common_key(generic, name, generic_value, row_number)
            elif type_name in custom and custom[type_name] != generic_value:
                raise ValueError(f"Common row {row_number}: conflicting custom Type {type_name!r}")
            else:
                custom[type_name] = generic_value

    result = {}
    if ssh_vrf:
        result["ssh_vrf"] = ssh_vrf
    if dns_servers or dns_search or dns_vrf:
        result["dns"] = {}
        if dns_servers:
            result["dns"]["servers"] = list(dict.fromkeys(dns_servers))
        if dns_search:
            result["dns"]["search"] = list(dict.fromkeys(dns_search))
        if dns_vrf:
            result["dns"]["vrf"] = dns_vrf
    if ntp_timezone or ntp_servers or ntp_vrf or ntp_src_port:
        result["ntp"] = {}
        if ntp_timezone:
            result["ntp"]["timezone"] = ntp_timezone
        if ntp_servers:
            result["ntp"]["servers"] = list(dict.fromkeys(ntp_servers))
        if ntp_vrf:
            result["ntp"]["vrf"] = ntp_vrf
        if ntp_src_port:
            result["ntp"]["src_port"] = ntp_src_port
    if syslog_servers:
        result["syslog"] = {"servers": syslog_servers}
    if ipv6_nd_defaults:
        result["ipv6_nd_defaults"] = ipv6_nd_defaults
    if bfd_offload is not None or bfd_profiles:
        result["bfd"] = {}
        if bfd_offload is not None:
            result["bfd"]["offload"] = bfd_offload
        if bfd_profiles:
            result["bfd"]["profile"] = bfd_profiles
    if bgp_graceful_restart:
        result["bgp_graceful_restart"] = bgp_graceful_restart
    if stp_state is not None or stp_priority is not None:
        result["stp"] = {}
        if stp_state is not None:
            result["stp"]["state"] = stp_state
        if stp_priority is not None:
            result["stp"]["priority"] = stp_priority
    result.update(custom)
    return result








def sw_port_profiles_from_intent(workbook):
    """Build reusable L2 port profiles from the Port Profiles worksheet."""
    profiles = {}
    for row_number, row in enumerate(intent_records(workbook, "Port Profiles"), start=2):
        name = text(row.get("Profile"))
        if not name:
            continue
        if name in profiles:
            raise ValueError(f"Port Profiles row {row_number}: duplicate Profile {name!r}")
        mode = text(row.get("Mode"))
        if mode not in {"access", "trunk"}:
            raise ValueError(f"Port Profiles row {row_number}: Mode must be access or trunk")
        profile = {"sw_port_mode": mode}
        description = text(row.get("Description"))
        if description:
            profile["description"] = description
        vlans = text(row.get("VLANs"))
        if mode == "access":
            try:
                profile["access_vlan"] = int(vlans)
            except (TypeError, ValueError) as error:
                raise ValueError(f"Port Profiles row {row_number}: access VLAN must be an integer") from error
        elif vlans == "all":
            profile["trunk_allowed_vlan_all"] = True
        elif vlans:
            values = [item.strip() for item in vlans.split(",") if item.strip()]
            if not values:
                raise ValueError(f"Port Profiles row {row_number}: trunk VLANs are required")
            # Keep every explicit trunk VLAN expression in one stable list
            # representation.  This covers a single range (for example
            # ``900-904``), multiple discrete VLANs, and mixed expressions.
            profile["trunk_allowed_vlan_list"] = [int(value) if value.isdigit() else value for value in values]
        else:
            raise ValueError(f"Port Profiles row {row_number}: trunk VLANs are required")
        native_vlan = row.get("Native VLAN")
        if native_vlan not in (None, ""):
            try:
                profile["trunk_untagged"] = int(native_vlan)
            except (TypeError, ValueError) as error:
                raise ValueError(f"Port Profiles row {row_number}: Native VLAN must be an integer") from error
        for column, key in (("STP BPDU Guard", "stp_bpduguard"), ("STP Port Admin Edge", "stp_portadminedge"), ("STP Auto Edge", "stp_portautoedge"), ("STP Port AutoEdge Disable", "stp_portautoedgedisable"), ("STP BPDU Filter", "stp_portbpdufilter")):
            value = optional_boolean(row, column, row_number, "Port Profiles")
            if value is not None:
                profile[key] = value
        options = json_options(row, row_number, "Port Profiles")
        if options:
            conflicts = set(profile) & set(options)
            if conflicts:
                raise ValueError(f"Port Profiles row {row_number}: Options JSON duplicates {sorted(conflicts)}")
            profile.update(options)
        profiles[name] = profile
    if not profiles:
        raise ValueError("Port Profiles has no rows; cannot generate sw_port_profiles.yaml")
    return profiles






def hostnames_from_intent(workbook_path):
    """Return editable Device-sheet hostnames in their worksheet order."""
    workbook = openpyxl.load_workbook(workbook_path, read_only=True, data_only=True)
    names = []
    for row in intent_records(workbook, "Devices"):
        hostname = text(row.get("Hostname"))
        if hostname:
            names.append(hostname)
    if not names:
        raise ValueError("Devices has no Hostname rows; cannot render host vars")
    duplicates = [name for name, count in Counter(names).items() if count > 1]
    if duplicates:
        raise ValueError(f"Devices contains duplicate Hostname values: {sorted(duplicates)}")
    return names
