"""Control network field definitions shared by the editor and workbook adapter."""
import ipaddress
import re

from .engine import HEADERS
from .legacy import CONFIG_SHEETS

# Keep the common fields first and include the compiler's advanced columns.
TABLES = {
    'Devices': ('Hostname', 'Group', 'Mgmt IP', 'Mgmt Gateway', 'Fabric Loopback', 'BGP ASN',
                'VLAN Templates Override', 'VTEP Enabled', 'VTEP Anycast IP', 'Notes'),
    'P2P': ('A Device', 'A Port', 'Z Device', 'Z Port', 'Port Profile', 'Layer', 'Link Type', 'LACP',
            'A Bond', 'Z Bond', 'A MLAG', 'Z MLAG', 'A EVPN MH ID', 'Z EVPN MH ID', 'LACP Bypass',
            'P2P IP Pool', 'BGP Profile', 'Notes', 'Source Sheet', 'Source Row'),
    'Interface': ('Managed Device', 'Cumulus Parent Interface', 'Member Source Ports', 'Breakout',
                  'Suggested Breakout', 'Parent Port'),
    'Port Profiles': ('Profile', 'Mode', 'VLANs', 'Native VLAN', 'Description', 'Options JSON'),
    'MLAG': ('Devices', 'SysMAC', 'Backup Peer IPs', 'Keepalive VRF', 'Peer IP', 'Priorities', 'Peerlink Members'),
    'VLAN': ('VLAN Template', 'VLAN ID', 'VRF', 'Description', 'IP', 'L2VNI', 'Scope Type', 'Scope',
             'VRR State', 'VRR VIP', 'Even IP', 'Odd IP', 'VRR VMAC', 'IPv6', 'VRR VIP6', 'Even IP6',
             'Odd IP6', 'IPv6 ND JSON'),
    'VRF Catalog': ('VRF', 'L3VNI', 'VXLAN Interface', 'Notes'),
    'VRF': ('VRF', 'Scope Type', 'Scope', 'BGP Profile', 'Loopback Source', 'Advertise Networks From',
            'EVPN Import RTs', 'EVPN Export RTs'),
    'BGP': ('BGP Profile', 'EVPN AF', 'IPv4 Connected', 'IPv4 Static', 'IPv4 Type5', 'IPv4 Default',
            'IPv6 Connected', 'IPv6 Static', 'IPv6 Type5', 'IPv6 Default', 'Import AF', 'Import From VRFs',
            'Import Route Map', 'IPv4 Type5 Route Map', 'IPv6 Type5 Route Map'),
    'BGP Peer': ('BGP Profile', 'Peer Group', 'Peer', 'Scope Type', 'Scope', 'VRF', 'Peer Group Description',
                 'Peer Type', 'BFD Profile', 'Enable BFD', 'Peer EVPN', 'Enable IPv4', 'Enable IPv6',
                 'Inbound Policy', 'Outbound Policy', 'Policy AF', 'Password', 'Soft Reconfiguration',
                 'Weight', 'Policy Direction', 'Policy Name'),
    'DHCP Relays': ('VRF', 'Interfaces', 'Servers', 'Scope Type', 'Scope', 'Upstream Interfaces',
                    'GIADDR', 'Server Group', 'Source IP'),
    'Prefix Lists': ('Prefix List', 'AF', 'Sequence', 'Action', 'Prefix', 'Min Prefix Len',
                     'Max Prefix Len', 'Scope Type', 'Scope'),
    'Route Maps': ('Route Map', 'Sequence', 'Action', 'Match Type', 'Match Value', 'Set Type',
                   'Set Value', 'Scope Type', 'Scope'),
    'Group Vars': ('Group', 'File', 'YAML Path', 'Value (YAML / JSON)', 'Value Type'),
    'Host Vars': ('Hostname', 'YAML Path', 'Value (YAML / JSON)', 'Value Type'),
    'Group Catalog': ('Group', 'Notes'),
    'Validation': ('Check', 'Status', 'Details', 'How to resolve'),
    'README': ('Notes',),
}
for sheet_name, headers, _ in CONFIG_SHEETS:
    extra = (column for column in headers if not column.endswith(' Loopback'))
    TABLES[sheet_name] = tuple(dict.fromkeys((*TABLES[sheet_name], *extra)))


SECTIONS = {
    'inventory': ('Devices',),
    'cabling': ('P2P', 'Interface', 'MLAG', 'Port Profiles'),
    'networks': ('VRF Catalog', 'VLAN', 'VRF', 'DHCP Relays'),
    'routing': ('BGP', 'BGP Peer', 'Prefix Lists', 'Route Maps'),
    'profiles': ('Group Catalog', 'Group Vars', 'Host Vars'),
}

PRIMARY = {
    'Devices': ('Hostname', 'Group', 'Mgmt IP', 'Mgmt Gateway', 'Fabric Loopback', 'BGP ASN'),
    'P2P': ('A Device', 'A Port', 'Z Device', 'Z Port', 'Port Profile', 'Link Type'),
    'VLAN': ('VLAN Template', 'VLAN ID', 'VRF', 'Description', 'Scope Type', 'Scope'),
    'DHCP Relays': ('Scope Type', 'Scope', 'VRF', 'Servers', 'Interfaces', 'Upstream Interfaces'),
}
SHEET_NAMES = {'Devices': 'Switches'}
ALIASES = {value: key for key, value in SHEET_NAMES.items()}
REFERENCES = {
    ('Interface', 'Managed Device'): ('Devices', 'Hostname'),
    ('Host Vars', 'Hostname'): ('Devices', 'Hostname'),
    **{(table, 'VRF'): ('VRF Catalog', 'VRF') for table in ('VRF', 'DHCP Relays', 'BGP Peer')},
    **{(table, 'BGP Profile'): ('BGP', 'BGP Profile') for table in ('VRF', 'BGP Peer', 'P2P')},
}
# Sites can also specify unmanaged endpoints, VLAN expressions, and names from host/group variables.
SUGGESTED_REFERENCES = {
    ('P2P', 'A Device'): ('Devices', 'Hostname'),
    ('P2P', 'Z Device'): ('Devices', 'Hostname'),
    ('P2P', 'Port Profile'): ('Port Profiles', 'Profile'),
    ('Port Profiles', 'Native VLAN'): ('VLAN', 'VLAN ID'),
    ('VLAN', 'VRF'): ('VRF Catalog', 'VRF'),
    ('MLAG', 'Keepalive VRF'): ('VRF Catalog', 'VRF'),
    ('BGP', 'Import From VRFs'): ('VRF Catalog', 'VRF'),
    **{('BGP', column): ('Route Maps', 'Route Map')
       for column in ('Import Route Map', 'IPv4 Type5 Route Map', 'IPv6 Type5 Route Map')},
    **{('BGP Peer', column): ('Route Maps', 'Route Map')
       for column in ('Inbound Policy', 'Outbound Policy', 'Policy Name')},
}

# Editor hints only. Identically named columns can have different semantics per sheet.
CHOICES = {
    ('VLAN', 'Scope Type'): ['global'],
    ('VRF', 'Scope Type'): ['group', 'device'],
    ('BGP Peer', 'Scope Type'): ['group', 'device'],
    ('DHCP Relays', 'Scope Type'): ['group', 'device', 'host'],
    ('Prefix Lists', 'Scope Type'): ['group'],
    ('Route Maps', 'Scope Type'): ['group'],
    ('Interface', 'Breakout'): ['x2', 'x4'],
    ('Interface', 'Suggested Breakout'): ['x2', 'x4'],
    ('P2P', 'LACP'): ['lacp', 'static'],
    ('Port Profiles', 'Mode'): ['access', 'trunk'],
    ('VRF', 'Loopback Source'): ['fabric_loopback', 'vtep_anycast', 'device_vrf_loopback'],
    ('BGP', 'Import AF'): ['ipv4-unicast', 'ipv6-unicast'],
    ('BGP Peer', 'Policy AF'): ['ipv4-unicast', 'ipv6-unicast'],
    ('BGP Peer', 'Policy Direction'): ['inbound', 'outbound'],
    ('Prefix Lists', 'AF'): ['ipv4', 'ipv6'],
    ('Prefix Lists', 'Action'): ['permit', 'deny'],
    ('Route Maps', 'Action'): ['permit', 'deny'],
    ('Route Maps', 'Match Type'): ['ip-prefix-list', 'source-protocol', 'type', 'interface'],
    ('Route Maps', 'Set Type'): ['community', 'ext-community-rt', 'ext-community-bw', 'as-path-prepend'],
    **{(table, 'Value Type'): ['auto', 'string', 'integer', 'boolean', 'list', 'object']
       for table in ('Group Vars', 'Host Vars')},
    **{('Devices', column): ['true', 'false'] for column in ('QoS RoCE State', 'STP State')},
    **{('Port Profiles', column): ['true', 'false'] for column in (
        'STP BPDU Guard', 'STP Port Admin Edge', 'STP Auto Edge', 'STP Port AutoEdge Disable', 'STP BPDU Filter',
    )},
}

# A site may also supply a literal address, ASN, ID, or other site-specific value.
SUGGESTIONS = {
    ('DHCP Relays', 'Source IP'): ['auto', 'giaddress'],
    ('MLAG', 'Peer IP'): ['linklocal'],
    ('VLAN', 'Gateway Mode'): ['l2', 'ip', 'vrr'],
    ('VRF', 'Advertise Networks From'): ['fabric_loopback', 'vtep_anycast', 'vrf_loopback', 'loopback_ip'],
    ('BGP Peer', 'Peer Type'): ['external', 'internal'],
    ('Devices', 'QoS RoCE Mode'): ['lossless', 'lossy'],
    **{('P2P', column): ['true', 'false'] for column in ('A MLAG', 'Z MLAG', 'A EVPN MH ID', 'Z EVPN MH ID')},
}
RANGES = {
    'VLAN ID': (1, 4094), 'BGP ASN': (1, 4294967295), 'L2VNI': (1, 16777215),
    'L3VNI': (1, 16777215), 'Sequence': (0, 4294967295), 'Weight': (0, 65535),
    'Min Prefix Len': (0, 128), 'Max Prefix Len': (0, 128), 'MTU': (576, 9216),
}
BOOLEAN = {
    'VTEP Enabled', 'VRR State', 'EVPN AF', 'Enable BFD', 'Peer EVPN', 'Enable IPv4', 'Enable IPv6',
    'Soft Reconfiguration', 'LACP Bypass', 'IPv4 Connected', 'IPv4 Static', 'IPv4 Type5', 'IPv4 Default',
    'IPv6 Connected', 'IPv6 Static', 'IPv6 Type5', 'IPv6 Default',
}
DEFAULTABLE = ('Mgmt Gateway', 'Mgmt IPv6 Gateway', 'MTU', 'NTP Servers', 'BGP ASN', 'VTEP Enabled', 'VLAN Templates Override')
RULE_FIELDS = {'Mgmt IP': 'management_pool', 'Mgmt IPv6': 'management_pool6',
               'Fabric Loopback': 'loopback_pool', 'BGP ASN': 'asn_start'}
FAMILIES = {'Mgmt IP': 4, 'Mgmt Gateway': 4, 'Mgmt IPv6': 6, 'Mgmt IPv6 Gateway': 6}
NEW_ROW_DEFAULTS = {'VLAN': {'Scope Type': 'global', 'VRR State': False}, 'BGP': {'EVPN AF': False}}
TABLES['Devices'] += ('MTU', 'NTP Servers', 'Mgmt IPv6', 'Mgmt IPv6 Gateway')


def worksheet_name(table, delivery=False):
    return SHEET_NAMES.get(table, table) if delivery else table


def field_info(table, column):
    result = {'type': 'text', 'required': column in HEADERS.get(table, ())}
    if column in RANGES:
        result.update(type='integer', minimum=RANGES[column][0], maximum=RANGES[column][1])
    elif column in BOOLEAN:
        result.update(type='boolean')
    elif column in ('Mgmt Gateway', 'Mgmt IPv6 Gateway'):
        result.update(type='address')
    elif column in ('Mgmt IP', 'Mgmt IPv6', 'VTEP Anycast IP') or column.endswith(' Loopback'):
        result.update(type='interface')
    elif column == 'Prefix':
        result.update(type='prefix')
    elif column == 'NTP Servers':
        result.update(type='servers')
    elif column == 'Password':
        result.update(type='secret')
    elif 'JSON' in column or column == 'Notes':
        result.update(type='multiline')
    if column in FAMILIES:
        result['family'] = FAMILIES[column]
    key = (table, column)
    if key in REFERENCES:
        result['reference'] = REFERENCES[key]
    if key in SUGGESTED_REFERENCES:
        result.update(reference=SUGGESTED_REFERENCES[key], allow_custom=True)
    if key in CHOICES:
        result['choices'] = CHOICES[key]
    if key in SUGGESTIONS:
        result.update(choices=SUGGESTIONS[key], allow_custom=True)
    if column == 'Group':
        result['group'] = True
    return result


def schema():
    return dict(sections=SECTIONS, tables={
        table: dict(sheet=worksheet_name(table, True), primary=PRIMARY.get(table, columns[:6]),
                    fields={column: field_info(table, column) for column in columns},
                    defaults=NEW_ROW_DEFAULTS.get(table, {}))
        for table, columns in TABLES.items()
    }, inheritable=DEFAULTABLE, allocation=RULE_FIELDS)


def validate_cell(table, column, value):
    """Validate edits without reinterpreting imported, unchanged workbook values."""
    if value is None or value == '':
        return None
    info = field_info(table, column)
    kind = info['type']
    if kind == 'integer':
        if type(value) is int or isinstance(value, str) and re.fullmatch(r'[0-9]{1,10}', value.strip()):
            result = int(value)
            if info['minimum'] <= result <= info['maximum']:
                return result
        raise ValueError(f'{column} 必须为 {info["minimum"]}–{info["maximum"]} 的整数。')
    if kind in ('address', 'interface', 'prefix'):
        parser = {'address': ipaddress.ip_address, 'interface': ipaddress.ip_interface,
                  'prefix': lambda text: ipaddress.ip_network(text, strict=False)}[kind]
        try:
            parsed = parser(str(value).strip())
            if info.get('family', parsed.version) != parsed.version:
                raise ValueError('Unexpected address family')
        except ValueError as error:
            raise ValueError(f'{column} 的 IP 地址或前缀无效。') from error
        return str(value).strip()
    if kind == 'boolean':
        token = str(value).lower().strip()
        if token in ('true', '1', 'yes', 'enabled', 'on', 'false', '0', 'no', 'disabled', 'off'):
            return token in ('true', '1', 'yes', 'enabled', 'on')
        raise ValueError(f'{column} 必须为布尔值。')
    if kind == 'servers':
        servers = re.split(r'[\s,]+', str(value).strip())
        if all(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.:-]{0,252}', item) for item in servers):
            return ', '.join(dict.fromkeys(servers))
        raise ValueError('NTP 服务器必须为 IP 地址或主机名。')
    if column == 'Hostname':
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,62}', str(value).strip()):
            raise ValueError('设备名称须为 1–63 个字符，仅接受字母、数字、点、连字符和下划线。')
        return str(value).strip()
    return value
