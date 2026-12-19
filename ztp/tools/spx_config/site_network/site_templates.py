"""Reusable site profiles and three-way template upgrades."""
from copy import deepcopy
from functools import lru_cache
import json
from pathlib import Path
import re
import uuid

from .design import blank_plan


TEMPLATE_KEYS = {
    'Group Catalog': ('Group',),
    'Port Profiles': ('Profile',),
    'VRF Catalog': ('VRF',),
    'VRF': ('VRF', 'Scope Type', 'Scope'),
    'VLAN': ('VLAN Template', 'VLAN ID', 'Scope Type', 'Scope'),
    'BGP': ('BGP Profile',),
    'BGP Peer': ('BGP Profile', 'Peer Group', 'Peer', 'Scope Type', 'Scope', 'VRF'),
    'Prefix Lists': ('Prefix List', 'AF', 'Sequence', 'Scope Type', 'Scope'),
    'Route Maps': ('Route Map', 'Sequence', 'Scope Type', 'Scope', 'Match Type', 'Match Value', 'Set Type'),
}
SAFE_FIELDS = {
    'Group Catalog': {'Group', 'VTEP State', 'Default VLAN Templates'},
    'Port Profiles': {'Profile', 'Mode', 'VLANs', 'Native VLAN',
                      'STP BPDU Guard', 'STP Port Admin Edge', 'STP Auto Edge', 'STP Port AutoEdge Disable', 'STP BPDU Filter'},
    'VRF Catalog': {'VRF', 'L3VNI', 'VXLAN Interface'},
    'VRF': {'VRF', 'Scope Type', 'Scope', 'BGP Profile', 'Loopback Source'},
    'VLAN': {'VLAN Template', 'VLAN ID', 'Scope Type', 'Scope', 'VRF', 'L2VNI', 'VRR State', 'Gateway Mode'},
    'BGP': {'BGP Profile', 'EVPN AF', 'IPv4 Connected', 'IPv4 Static', 'IPv4 Type5', 'IPv4 Default',
            'IPv6 Connected', 'IPv6 Static', 'IPv6 Type5', 'IPv6 Default', 'Import AF', 'Import From VRFs',
            'Import Route Map', 'IPv4 Type5 Route Map', 'IPv6 Type5 Route Map'},
    'BGP Peer': {'BGP Profile', 'Peer Group', 'Peer', 'Scope Type', 'Scope', 'VRF', 'Peer Type',
                 'BFD Profile', 'Enable BFD', 'Peer EVPN', 'Enable IPv4', 'Enable IPv6'},
    'Prefix Lists': {'Prefix List', 'AF', 'Sequence', 'Action', 'Prefix', 'Min Prefix Len', 'Max Prefix Len', 'Scope Type', 'Scope'},
    'Route Maps': {'Route Map', 'Sequence', 'Action', 'Match Type', 'Match Value', 'Set Type', 'Set Value', 'Scope Type', 'Scope'},
}
ROLE_FIELDS = {'MTU', 'VTEP Enabled', 'VLAN Templates Override'}


def stable_id(seed):
    return uuid.uuid5(uuid.NAMESPACE_URL, f'spx-control/{seed}').hex


def structure(plan):
    result = {
        'tables': {}, 'group_contract': plan['group_contract'], 'planning': {},
    }
    for sheet, fields in SAFE_FIELDS.items():
        rows = []
        for row in plan['tables'][sheet]['rows']:
            data = {column: value for column, value in row['data'].items() if column in fields}
            if not data or str(data.get('Scope Type', '')).lower() in ('host', 'device'):
                continue
            if sheet == 'BGP Peer':
                # Only retain reusable peer-group definitions; peers are site inputs.
                if data.get('Peer'):
                    continue
                data.pop('Peer', None)
            if sheet == 'Prefix Lists' and data.get('Prefix') not in ('0.0.0.0/0', '::/0'):
                data.pop('Prefix', None)
            if sheet == 'Route Maps':
                if data.get('Match Type') not in ('ip-prefix-list', 'ipv6-prefix-list', 'source-protocol', 'type'):
                    data.pop('Match Value', None)
                data.pop('Set Value', None)
            if sheet == 'VLAN' and data.get('VRR State'):
                data['VRR State'] = False
            rows.append(data)
        result['tables'][sheet] = rows
    planning = plan.get('planning', {})
    result['planning']['defaults'] = {k: v for k, v in planning.get('defaults', {}).items() if k in ROLE_FIELDS}
    result['planning']['roles'] = {role: {k: v for k, v in fields.items() if k in ROLE_FIELDS}
                                  for role, fields in planning.get('roles', {}).items()}
    return result


@lru_cache(maxsize=1)
def builtins():
    directory = Path(__file__).with_name('profiles')
    return [dict(id='builtin-' + name.lower(), name=name, revision=1,
                 structure=json.loads((directory / (name.lower() + '-v1.json')).read_text(encoding='utf-8')))
            for name in ('Denver', 'TaiNan')]


def pin(template):
    return {key: template[key] for key in ('id', 'name', 'revision')}


def template_row_key(sheet, data):
    return tuple(str(data.get(column) or '') for column in TEMPLATE_KEYS[sheet])


def update_plan(plan, template, prior=None):
    result = deepcopy(plan)
    latest = template['structure']
    previous = prior['structure'] if prior else None
    skipped = []
    for sheet, rows in latest['tables'].items():
        table = result['tables'][sheet]
        old = {template_row_key(sheet, item): item for item in previous['tables'].get(sheet, ())} if previous else {}
        new = {template_row_key(sheet, item): item for item in rows}
        current = {template_row_key(sheet, row['data']): row for row in table['rows']}
        for key in dict.fromkeys([*old, *new]):
            following, base, present = new.get(key), old.get(key), current.get(key)
            if base == following:
                continue
            label = ' / '.join(key).strip(' /')
            if previous and base is not None and not present:
                skipped.append({'sheet': sheet, 'row': label})
                continue
            if following is None:
                if present['data'] != base:
                    skipped.append({'sheet': sheet, 'row': label})
                else:
                    table['rows'].remove(present)
                continue
            if not present:
                row_id = stable_id(f'{template["id"]}:{sheet}:{key}')
                present = {'id': row_id, 'data': {}}
                table['rows'].append(present)
            for column in following:
                if column not in table['columns']:
                    table['columns'].append(column)
            for column in dict.fromkeys([*(base or {}), *following]):
                old_value, new_value = (base or {}).get(column), following.get(column)
                if old_value == new_value:
                    continue
                existing = present['data'].get(column)
                if previous and existing not in (old_value, new_value):
                    skipped.append({'sheet': sheet, 'row': f'{label} / {column}'})
                elif column in following:
                    present['data'][column] = deepcopy(new_value)
                else:
                    present['data'].pop(column, None)
    if not previous or result['group_contract'] == previous['group_contract']:
        result['group_contract'] = latest['group_contract']
    elif latest['group_contract'] != previous['group_contract']:
        skipped.append({'sheet':'站点设置','row':'设备组继承规则'})
    policy = result.setdefault('planning', {})
    values = latest['planning']
    base = previous['planning'] if previous else {}
    domains = [('defaults', policy.setdefault('defaults', {}), base.get('defaults', {}), values.get('defaults', {}))]
    role_sets = policy.setdefault('roles', {})
    for role in dict.fromkeys([*base.get('roles', {}), *values.get('roles', {})]):
        domains.append((role, role_sets.setdefault(role, {}), base.get('roles', {}).get(role, {}),
                        values.get('roles', {}).get(role, {})))
    for name, current, old, new in domains:
        for field in dict.fromkeys([*old, *new]):
            if previous and old.get(field) == new.get(field):
                continue
            if previous and current.get(field) != old.get(field):
                skipped.append({'sheet':'站点设置','row': f'{name} / {field}'})
            elif field in new:
                current[field] = new[field]
            else:
                current.pop(field, None)
    policy['template'] = pin(template)
    return result, skipped


def from_template(template):
    plan = blank_plan()
    for sheet in TEMPLATE_KEYS:
        plan['tables'][sheet]['rows'] = []
    return update_plan(plan, template)[0]


def valid_name(name):
    if not isinstance(name, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_. -]{0,79}', name):
        raise ValueError('模板名称须为 1–80 个字符。')
    return name.strip()
