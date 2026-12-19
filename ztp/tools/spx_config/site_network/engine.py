"""Read-only Excel compilation. No network operations or publication here."""
import copy
import ipaddress
import re
from pathlib import Path
from dataclasses import dataclass

import openpyxl

from . import legacy
from .model import Groups, Report, safe_name, dump_yaml

SHEETS = {"Devices", "Group Catalog", "Group Vars", "Host Vars", "DHCP Relays",
          "VRF Catalog", "VRF", "VLAN", "BGP", "BGP Peer", "Prefix Lists", "Route Maps",
          "Port Profiles", "MLAG", "P2P", "Interface", "Validation", "README"}
HEADERS = {
    "Devices": {"Hostname", "Group"}, "Group Catalog": {"Group"},
    "Group Vars": {"Group", "File", "YAML Path", "Value (YAML / JSON)"},
    "Host Vars": {"Hostname", "YAML Path", "Value (YAML / JSON)"},
    "DHCP Relays": {"Scope Type", "Scope", "VRF", "Interfaces", "Servers"},
    "VRF Catalog": {"VRF", "L3VNI", "VXLAN Interface"},
    "VRF": {"Scope Type", "Scope", "VRF", "BGP Profile"},
    "VLAN": {"Scope Type", "VLAN Template", "VLAN ID", "VRF", "VRR State"},
    "BGP": {"BGP Profile", "EVPN AF"},
    "BGP Peer": {"BGP Profile", "Peer Group", "Peer"},
    "Prefix Lists": {"Prefix List", "AF", "Sequence", "Action", "Prefix", "Scope Type", "Scope"},
    "Route Maps": {"Route Map", "Sequence", "Action", "Match Type", "Match Value", "Set Type", "Set Value", "Scope Type", "Scope"},
    "Port Profiles": {"Profile", "Mode", "VLANs", "Native VLAN"},
    "MLAG": {"Devices", "SysMAC", "Backup Peer IPs", "Keepalive VRF", "Peer IP", "Priorities", "Peerlink Members"},
    "P2P": {"A Device", "A Port", "Z Device", "Z Port", "Port Profile"},
    "Interface": {"Managed Device", "Cumulus Parent Interface", "Member Source Ports", "Breakout", "Suggested Breakout"},
}


def records(workbook, sheet):
    """Keep actual Excel row numbers, including gaps."""
    ws = workbook[sheet]
    rows = ws.iter_rows(values_only=True)
    headers = next(rows)
    for number, row in enumerate(rows, 2):
        if any(v not in (None, "") for v in row):
            yield number, dict(zip(headers, row))


def vlan_ids(value):
    if isinstance(value, bool):
        raise ValueError("Boolean is not a VLAN ID")
    tokens = value if isinstance(value, list) else [value]
    result = set()
    for token in tokens:
        for part in str(token).split(","):
            match = re.fullmatch(r"\s*(\d+)(?:\s*-\s*(\d+))?\s*", part)
            if not match:
                raise ValueError(f"Invalid VLAN expression {part!r}")
            first, last = int(match[1]), int(match[2] or match[1])
            if not 1 <= first <= last <= 4094:
                raise ValueError(f"VLAN range must be ascending within 1..4094: {part}")
            result.update(range(first, last + 1))
    return result


def check_port_profile(profile):
    mode = profile.get("sw_port_mode")
    trunk_keys = {k for k in profile if k.startswith("trunk_")}
    if mode == "access":
        if trunk_keys or len(vlan_ids(profile.get("access_vlan"))) != 1:
            raise ValueError("Access profile must have one access_vlan and no trunk/native fields")
    elif mode == "trunk":
        if "access_vlan" in profile:
            raise ValueError("Trunk profile cannot contain access_vlan")
        choices = [k for k in ("trunk_allowed_vlan_all", "trunk_allowed_vlan_list", "trunk_allowed_vlan_range") if profile.get(k)]
        if len(choices) != 1:
            raise ValueError("Trunk profile must specify exactly one allowed-VLAN representation")
        if choices[0] != "trunk_allowed_vlan_all":
            vlan_ids(profile[choices[0]])
        if "trunk_untagged" in profile and len(vlan_ids(profile["trunk_untagged"])) != 1:
            raise ValueError("Native VLAN must be one VLAN")
    else:
        raise ValueError(f"Unknown port mode {mode!r}")


def breakout_members(interfaces):
    valid = set(interfaces)
    lanes = set()
    for name, config in interfaces.items():
        if config.get("breakout"):
            match = re.fullmatch(r"(?:x([248])|([248])x)", str(config["breakout"]))
            if not match or not re.fullmatch(r"swp\d+", name):
                raise ValueError(f"Invalid breakout on {name}: {config['breakout']}")
            lanes.update(f"{name}s{i}" for i in range(int(match[1] or match[2])))
    # Listing a child interface does not create its parent breakout.
    for name in interfaces:
        if re.fullmatch(r"swp\d+s\d+", name) and name not in lanes:
            raise ValueError(f"Undefined breakout member {name}")
    return valid | lanes


@dataclass
class Compilation:
    devices: list
    hosts: dict
    documents: dict
    inventory: str
    report: Report
    effective: dict
    groups: dict

    def write(self, path):
        self.report.require_ok()
        path.mkdir(parents=True, exist_ok=True)
        (path / "inventory.ini").write_text(self.inventory, encoding="utf-8")
        for name, values in self.hosts.items():
            dump_yaml(path / "host_vars" / (name + ".yaml"), values)
        for (group, stem), values in self.documents.items():
            dump_yaml(path / "group_vars" / group / (stem + ".yaml"), values)


def validate_rows(site, wb, groups, report):
    from .fields import validate_cell

    devices = []
    seen = set()
    used_addresses = {}
    for n, row in records(wb, "Devices"):
        name = legacy.text(row.get("Hostname"))
        try:
            column = "Hostname"
            safe_name(name, column)
            if name in seen or name == "localhost":
                raise ValueError("Duplicate or reserved Hostname")
            column = "Group"
            group = legacy.text(row.get(column))
            if group in {"all", "local", "ungrouped"}:
                raise ValueError("Devices must belong to a named device group")
            groups.for_group(group)
            allocated = []
            for column in ("Mgmt IP", "Mgmt IPv6", "Fabric Loopback", "VTEP Anycast IP"):
                if legacy.text(row.get(column)):
                    address = ipaddress.ip_interface(str(row[column])).ip
                    if column != "VTEP Anycast IP":
                        key = (column, address)
                        if key in used_addresses:
                            raise ValueError(f"{column} {address} is also assigned to {used_addresses[key]}")
                        allocated.append(key)
            for column in ("Mgmt IPv6", "Mgmt IPv6 Gateway", "MTU", "NTP Servers"):
                if row.get(column) not in (None, ""):
                    row[column] = validate_cell("Devices", column, row[column])
            column = "BGP ASN"
            if row.get("BGP ASN") not in (None, "") and not 1 <= int(row["BGP ASN"]) <= 4294967295:
                raise ValueError("BGP ASN out of range")
            row["Hostname"], row["Group"] = name, group
            seen.add(name)
            used_addresses.update(dict.fromkeys(allocated, name))
            devices.append(row)
        except (ValueError, TypeError) as e:
            report.error("DEVICE", e, name or "@site", "Devices", n, column)
    if not devices:
        report.error("DEVICES_EMPTY", "Devices has no valid rows")
    vrfs = {r["VRF"] for _, r in records(wb, "VRF Catalog")} | {"default", "mgmt"}
    bgps = {r["BGP Profile"] for _, r in records(wb, "BGP")}
    for sheet in ("Group Catalog", "Group Vars", "Host Vars", "DHCP Relays", "VRF", "VLAN", "BGP Peer", "Prefix Lists", "Route Maps", "Interface"):
        for n, row in records(wb, sheet):
            device = row.get("Hostname") or row.get("Managed Device") or "@site"
            try:
                for column in ("Hostname", "Managed Device"):
                    if column in row and row[column] not in seen:
                        raise ValueError(f"Unknown device {row[column]!r}")
                if "Group" in row and row["Group"] not in groups.children:
                    raise ValueError(f"Unknown Group {row['Group']!r}")
                scope_type = (legacy.text(row.get("Scope Type")) or "").lower()
                scope = legacy.text(row.get("Scope"))
                if scope_type in {"host", "device"}:
                    device = scope or "@site"
                    if scope not in seen:
                        raise ValueError(f"Unknown device Scope {scope!r}")
                elif scope_type == "group":
                    if scope not in groups.children:
                        raise ValueError(f"Unknown group Scope {scope!r}")
                elif scope_type not in {"", "global"}:
                    raise ValueError(f"Invalid Scope Type {scope_type!r}")
                if sheet in {"VRF", "DHCP Relays", "Prefix Lists", "Route Maps"} and not scope_type:
                    raise ValueError("Scope Type is required")
                if sheet == "VLAN" and scope_type not in {"", "global"}:
                    raise ValueError("Existing VLAN schema supports global templates; select them using Devices/Host Vars")
                if legacy.text(row.get("VRF")) and row["VRF"] not in vrfs:
                    if sheet == "VLAN":
                        report.warning("CATALOG_VRF_REFERENCE", f"Template {row['VLAN Template']}: VRF {row['VRF']!r} is absent from VRF Catalog; selecting this template requires the VRF on the device", sheet=sheet, row=n)
                    else:
                        raise ValueError(f"Unknown VRF {row['VRF']!r}")
                if legacy.text(row.get("BGP Profile")) and row["BGP Profile"] not in bgps:
                    raise ValueError(f"Unknown BGP Profile {row['BGP Profile']!r}")
                if sheet == "Host Vars":
                    legacy.yaml_cell_value(row.get("Value (YAML / JSON)"), sheet, n, row.get("Value Type"))
                if sheet == "DHCP Relays":
                    legacy.dhcp_relay_record(row, n)
                if sheet == "Prefix Lists":
                    prefix = ipaddress.ip_network(str(row["Prefix"]), strict=False)
                    low, high = row.get("Min Prefix Len"), row.get("Max Prefix Len")
                    for bound in (low, high):
                        if bound not in (None, "") and not prefix.prefixlen <= int(bound) <= prefix.max_prefixlen:
                            raise ValueError("Prefix length bounds must match prefix and AF")
            except (ValueError, TypeError, KeyError) as e:
                report.error("REFERENCE", e, device, sheet, n)
    for n, row in records(wb, "MLAG"):
        names = [s.strip() for s in str(row.get("Devices") or "").split(",")]
        if len(names) != 2 or len(set(names)) != 2 or not set(names) <= seen:
            report.error("MLAG_PAIR", "MLAG requires exactly two distinct valid Devices", ",".join(names), "MLAG", n)
    endpoints = {}
    for n, row in records(wb, "P2P"):
        for local, remote in (("A ", "Z "), ("Z ", "A ")):
            device, port = legacy.text(row.get(local + "Device")), legacy.text(row.get(local + "Port"))
            if device not in seen or not port or legacy.is_management_port(port):
                continue
            peer = (legacy.text(row.get(remote + "Device")), legacy.text(row.get(remote + "Port")))
            key = (device, port.lower())
            if key in endpoints and endpoints[key][0] != peer:
                _, previous_row = endpoints[key]
                report.error("PORT_CONFLICT", f"{port} is already connected in P2P row {previous_row}",
                             device, "P2P", n, local + "Port")
            else:
                endpoints.setdefault(key, (peer, n))

    # Duplicate mappings must not silently overwrite earlier rows.
    mappings = {}
    for n, row in records(wb, "Interface"):
        device = row.get("Managed Device")
        try:
            parents = legacy.expand_parent_interfaces(row.get("Cumulus Parent Interface"), n)
            if any(not re.fullmatch(r"swp\d+", p) for p in parents):
                raise ValueError("Cumulus Parent Interface must contain swpN ports/ranges")
            breakout = legacy.normalize_breakout(row.get("Breakout")) or legacy.normalize_breakout(row.get("Suggested Breakout"))
            if breakout and breakout not in {"x2", "x4", "x8", "2x", "4x", "8x"}:
                raise ValueError(f"Invalid breakout {breakout!r}")
            for member in legacy.expand_source_ports(row.get("Member Source Ports"), n):
                key = (device, member)
                value = (parents, breakout)
                if key in mappings and mappings[key] != value:
                    raise ValueError(f"Conflicting mapping for member {member}")
                mappings[key] = value
        except ValueError as e:
            report.error("INTERFACE", e, device, "Interface", n)
    return devices


def validate_effective(name, values, report, external_interfaces=None):
    """Check the same top-level variable precedence that Ansible consumes."""
    profiles = values.get("sw_port_profiles", {})
    bgps = values.get("bgp_profiles", {})
    vrfs = values.get("vrfs", {})
    policies = values.get("common_policies", {})
    local_policies = values.get("policies", {})
    route_maps = {**policies.get("route_map", {}), **local_policies.get("route_map", {})}
    prefix_lists = {**policies.get("prefix_list", {}), **local_policies.get("prefix_list", {})}
    interfaces = values.get("interfaces", {})
    bonds = values.get("bonds", {})
    try:
        valid = breakout_members(interfaces)
    except ValueError as e:
        report.error("BREAKOUT", e, name)
        valid = set(interfaces)
    for profile, definition in profiles.items():
        try:
            check_port_profile(definition)
        except (ValueError, TypeError) as e:
            report.error("PORT_PROFILE", f"{profile}: {e}", name)
    member_owner = {}
    for scope, entries in (("interface", interfaces), ("bond", bonds)):
        for port, config in entries.items():
            pf = config.get("sw_port_profile")
            if pf and pf not in profiles:
                report.error("UNDEFINED_PROFILE", f"{scope} {port}: {pf}", name)
            for member in config.get("bond_members", []):
                if member in member_owner and member_owner[member] != port:
                    report.error("BOND_MEMBER", f"{member} belongs to two bonds", name)
                member_owner[member] = port
                if member not in valid:
                    report.error("BOND_MEMBER", f"{port}: undefined member {member}", name)
                if interfaces.get(member, {}).get("sw_port_profile"):
                    report.error("BOND_PROFILE", f"{member}: L2 profile must be on bond {port}", name)
            definition = profiles.get(pf, {})
            bridged = set()
            for key in ("access_vlan", "trunk_allowed_vlan_list", "trunk_allowed_vlan_range", "trunk_untagged"):
                if key in definition:
                    try:
                        bridged |= vlan_ids(definition[key])
                    except ValueError:
                        pass  # Already reported by profile validation.
            for vid, sub in config.get("subinterfaces", {}).items():
                number = int(sub.get("vlan", vid))
                if number == 1 or number in bridged or definition.get("trunk_allowed_vlan_all"):
                    report.error("ACCESS_TRUNK_CONFLICT", f"{port}.{vid}: routed VLAN {number} is VLAN 1 or also bridged", name)
    for template in values.get("vlan_templates", []):
        if template not in values.get("vlan_profiles", {}):
            report.error("VLAN_PROFILE", f"Undefined VLAN template {template}", name)
        for vid, vlan in values.get("vlan_profiles", {}).get(template, {}).get("vlans", {}).items():
            if vlan.get("vrf") and vlan["vrf"] not in vrfs:
                report.error("VLAN_VRF_REFERENCE", f"{template}/{vid}: undefined device VRF {vlan['vrf']}", name)
    def route_ref(ref, where):
        if ref and ref not in route_maps:
            report.error("ROUTE_MAP_REFERENCE", f"{where}: undefined route-map {ref}", name)
    for rm, rules in route_maps.items():
        if not isinstance(rules, dict):
            report.error("ROUTE_MAP", f"{rm}: expected mapping", name)
            continue
        for seq, rule in rules.items():
            if not isinstance(rule, dict):
                continue
            prefix = rule.get("match", {}).get("ip_prefix_list")
            if prefix and prefix not in prefix_lists:
                report.error("PREFIX_LIST_REFERENCE", f"{rm}/{seq}: undefined prefix-list {prefix}", name)
    for vrf, config in vrfs.items():
        bgp = config.get("bgp", {})
        pf = bgp.get("bgp_profile")
        if pf and pf not in bgps:
            report.error("BGP_PROFILE", f"{vrf}: undefined BGP Profile {pf}", name)
        profile = bgps.get(pf, {})
        peer_groups = copy.deepcopy(profile.get("peer_groups", {}))
        legacy.merge_yaml_mapping(peer_groups, bgp.get("peer_groups", {}))
        for af in ("ipv4_unicast_af", "ipv6_unicast_af"):
            settings = profile.get(af, {})
            route_ref(settings.get("route_import", {}).get("route_map"), f"{vrf}/{af}")
            route_ref(settings.get("export_to_evpn_route_map"), f"{vrf}/{af}/to-evpn")
            for imported in settings.get("route_import", {}).get("from_vrf", []):
                if imported not in vrfs:
                    report.error("VRF_REFERENCE", f"{vrf}: imported VRF {imported} is not on this device", name)
        for pg, settings in peer_groups.items():
            policy = settings.get("policy", {})
            for direction in ("inbound", "outbound"):
                route_ref(policy.get(direction), f"{vrf}/{pg}/{direction}")
            peers = settings.get("peers", {})
            for peer in peers:
                if re.fullmatch(r"swp\d+s\d+", str(peer)) and peer not in valid:
                    report.error("BREAKOUT_PEER", f"{vrf}/{pg}: undefined breakout member {peer}", name)
                if isinstance(peers, dict):
                    route_ref((peers[peer] or {}).get("policy", {}).get("name"), f"{vrf}/{pg}/{peer}")
        for peer, settings in bgp.get("peers", {}).items():
            if settings.get("peer_group") and settings["peer_group"] not in peer_groups:
                report.error("PEER_GROUP", f"{vrf}/{peer}: undefined peer-group {settings['peer_group']}", name)
            if re.fullmatch(r"swp\d+s\d+", str(peer)) and peer not in valid:
                report.error("BREAKOUT_PEER", f"{vrf}: undefined breakout member {peer}", name)
        for key in ("aggregate_routes", "aggregate_routes_ipv6", "networks"):
            for prefix in bgp.get(key, []):
                try:
                    ipaddress.ip_network(str(prefix), strict=False)
                except ValueError as e:
                    report.error("BGP_PREFIX", f"{vrf}/{key}: {e}", name)
    known_interfaces = valid | set(bonds) | {"eth0", "lo"}
    for profile in values.get("vlan_profiles", {}).values():
        known_interfaces.update(f"vlan{v}" for v in profile.get("vlans", {}))
    known_interfaces.update(f"vlan{v}_l3" for v in values.get("vxlan_int", {}).values())
    relay_groups, relay_interfaces, relay_sources = set(), set(), {}
    for relay in values.get("dhcp_relay", []):
        vrf = relay.get("vrf")
        group_key = (vrf, relay.get("server_group", "servers"))
        if group_key in relay_groups:
            report.error("DHCP_GROUP", f"Duplicate DHCP relay server group {group_key}; combine its interfaces in one row", name)
        relay_groups.add(group_key)
        for interface in relay.get("interfaces", []):
            key = (vrf, interface)
            if key in relay_interfaces:
                report.error("DHCP_GROUP", f"DHCP downstream interface assigned more than once: {key}", name)
            relay_interfaces.add(key)
        if "source_ip" in relay:
            if vrf in relay_sources and relay_sources[vrf] != relay["source_ip"]:
                report.error("DHCP_SOURCE", f"Conflicting source-ip for DHCP relay VRF {vrf}", name)
            relay_sources[vrf] = relay["source_ip"]
        if relay.get("vrf") not in vrfs and relay.get("vrf") not in {"default", "mgmt"}:
            report.error("DHCP_VRF", f"Unknown relay VRF {relay.get('vrf')}", name)
        for interface in relay.get("interfaces", []) + relay.get("upstream", []):
            if interface not in known_interfaces:
                reason = (external_interfaces or {}).get(interface)
                if reason:
                    report.warning("EXTERNAL_DHCP_INTERFACE", f"{interface}: {reason}", name)
                else:
                    report.error("DHCP_INTERFACE", f"Unknown relay interface {interface}", name)


def compile_site(site, report=None):
    report = report or Report(site.name)
    groups = Groups(site.contract)
    template_groups = set()
    for template in Path(__file__).with_name("templates").glob("*.j2"):
        template_groups.update(re.findall(r"groups\[['\"]([A-Za-z0-9_]+)['\"]\]", template.read_text()))
    missing_groups = template_groups - set(groups.children)
    if missing_groups:
        report.error("TEMPLATE_GROUPS", f"Preserved templates require these group sections (empty is allowed): {sorted(missing_groups)}")
    wb = openpyxl.load_workbook(site.workbook, read_only=True, data_only=True, keep_links=False)
    try:
        for sheet in wb:
            if (sheet.max_row or 0) > 100000 or (sheet.max_column or 0) > 256:
                raise ValueError('Excel 表格范围过大。')
        missing = SHEETS - set(wb.sheetnames)
        if missing:
            report.error("SHEETS", f"Missing worksheets: {sorted(missing)}")
        for sheet, expected in HEADERS.items():
            if sheet in wb.sheetnames:
                absent = expected - set(next(wb[sheet].values))
                if absent:
                    report.error("HEADERS", f"Missing columns: {sorted(absent)}", sheet=sheet, row=1)
        report.require_ok()
        devices = validate_rows(site, wb, groups, report)
        report.require_ok()
        wb.compiler_group_memberships = {row["Hostname"]: groups.for_group(row["Group"]) for row in devices}
        documents = {("all", "vlan_profiles"): {"vxlan_int": legacy.vxlan_int_from_catalog(wb), "vlan_profiles": legacy.vlan_profiles_from_intent(wb)},
                     ("all", "bgp_profiles"): {"bgp_profiles": legacy.bgp_profiles_from_intent(wb)}}
        for (group, file), value in legacy.group_vars_from_intent(site.cluster_file, wb).items():
            stem = file[:-5] if file.endswith(".yaml") else file[:-4] if file.endswith(".yml") else file
            safe_name(stem, "Group Vars filename")
            key = (group, stem)
            if key in documents:
                report.error("GENERATED_FILE_COLLISION", f"Group Vars file collides with generated {group}/{stem}")
            documents[key] = value
        explicit = legacy.sw_port_profiles_from_intent(wb)
        profiles = copy.deepcopy(explicit)
        hosts = {}
        exceptions = site.config.get("validation", {}).get("external_ports", {})
        for row in devices:
            name = row["Hostname"]
            try:
                host, automatic, unresolved, warnings = legacy.preview_host_vars_from_intent(site.cluster_file, site.workbook, name, workbook=wb)
                for issue in unresolved:
                    match = re.fullmatch(r"row (\d+): no Interface Intent mapping for source port '([^']+)'", issue)
                    exception = exceptions.get(name, {})
                    if match and match[2] in exception.get("ports", []) and exception.get("reason"):
                        report.warning("EXTERNAL_PORT_EXCLUDED", issue + "; " + exception["reason"], name, "P2P", int(match[1]))
                    else:
                        report.error("UNRESOLVED_INTERFACE", issue, name, "P2P", int(match[1]) if match else None)
                for warning in warnings:
                    row_match = re.match(r"row (\d+):", warning)
                    if warning.startswith("conflicting") and not warning.startswith("conflicting description"):
                        report.error("INTENT_CONFLICT", warning, name, "P2P")
                    else:
                        report.warning("INFERRED_INTERFACE" if "inferred direct interface" in warning else "DESCRIPTION", warning,
                                       name, "P2P", int(row_match[1]) if row_match else None)
                for pf, definition in automatic.items():
                    if pf in profiles:
                        # Extras such as description/STP are retained, but the VLAN/mode must agree.
                        for k, v in definition.items():
                            if profiles[pf].get(k) != v:
                                report.error("PROFILE_COLLISION", f"{pf}: explicit and automatic {k} disagree", name)
                    else:
                        profiles[pf] = definition
                hosts[name] = host
            except (ValueError, TypeError, KeyError) as e:
                report.error("COMPILE_HOST", e, name)
        if ("all", "sw_port_profiles") in documents:
            report.error("GENERATED_FILE_COLLISION", "Group Vars must not overwrite generated sw_port_profiles.yaml")
        documents[("all", "sw_port_profiles")] = {"sw_port_profiles": profiles}
        effective = {}
        memberships = {group: [] for group in groups.children}
        for row in devices:
            name = row["Hostname"]
            if name not in hosts:
                continue
            values = {}
            for group in groups.for_group(row["Group"]):
                memberships[group].append(name)
                for (owner, stem), document in sorted(documents.items()):
                    if owner == group:
                        values.update(copy.deepcopy(document))
            values.update(copy.deepcopy(hosts[name]))
            if row.get("Mgmt IPv6"):
                values["mgmt_ipv6"] = row["Mgmt IPv6"]
            if row.get("Mgmt IPv6 Gateway"):
                values["mgmt_gw6"] = row["Mgmt IPv6 Gateway"]
            if row.get("MTU") not in (None, ""):
                for collection in ("interfaces", "bonds"):
                    for _, link in (values.get(collection) or {}).items():
                        if isinstance(link, dict):
                            link.setdefault("mtu", int(row["MTU"]))
            host_ntp = hosts[name].get("ntp", {})
            retained = row.get("Control Inherited NTP") and isinstance(host_ntp, dict) and "servers" in host_ntp
            if row.get("NTP Servers") and not retained:
                ntp = values.get("ntp")
                if not isinstance(ntp, dict):
                    ntp = values["ntp"] = {}
                ntp["servers"] = re.split(r"[\s,]+", str(row["NTP Servers"]).strip())
            effective[name] = values
            validate_effective(name, values, report, site.config.get("validation", {}).get("external_interfaces", {}).get(name))
        report.counts.update(devices=len(devices), host_vars=len(hosts), group_vars=len(documents))
        report.require_ok()
        return Compilation(devices, hosts, documents, groups.render(devices), report, effective, memberships)
    finally:
        wb.close()
