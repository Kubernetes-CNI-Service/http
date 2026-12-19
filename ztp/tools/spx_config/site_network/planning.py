"""Apply Control workspace edits, indexed by the stable row identities."""
from collections import Counter
from copy import deepcopy
import ipaddress
import re

from .fields import DEFAULTABLE, FAMILIES, RULE_FIELDS, validate_cell


DEVICE_REFERENCES = {'P2P': ('A Device', 'Z Device'), 'Interface': ('Managed Device',),
                     'Host Vars': ('Hostname',)}
DEFAULT_KEYS = {'defaults', 'roles', 'rules', 'template'}
EMPTY = (None, '')
DIFF_LIMIT = 5000


def device_names(plan):
    return {row['id']: row['data'].get('Hostname') for row in plan['tables']['Devices']['rows']}


def rewrite_device_refs(plan, renames, excluded=()):
    if not renames:
        return
    excluded = set(excluded)
    for sheet, table in plan['tables'].items():
        for row in table['rows']:
            data = row['data']
            columns = list(DEVICE_REFERENCES.get(sheet, ()))
            if str(data.get('Scope Type', '')).lower() in ('host', 'device'):
                columns.append('Scope')
            for column in columns:
                if (sheet, row['id'], column) not in excluded and data.get(column) in renames:
                    data[column] = renames[data[column]]
            if sheet == 'MLAG' and isinstance(data.get('Devices'), str) and (sheet, row['id'], 'Devices') not in excluded:
                data['Devices'] = ''.join(renames.get(token, token) for token in re.split(r'([,;\s]+)', data['Devices']))
    for key in ('external_ports', 'external_interfaces'):
        entries = plan['settings'].get('validation', {}).get(key, {})
        for name in renames:
            if name in entries and renames[name] in entries and renames[name] not in renames:
                raise ValueError('更名与设备校验例外冲突。')
        if entries:
            plan['settings']['validation'][key] = {renames.get(name, name): value for name, value in entries.items()}


def reconcile_names(before, after, excluded=()):
    prior, current = device_names(before), device_names(after)
    renames = {name: current[key] for key, name in prior.items()
               if name and current.get(key) and current[key] != name}
    if renames:
        names = [value.casefold() for value in current.values() if isinstance(value, str) and value]
        if len(names) != len(set(names)):
            raise ValueError('设备名称重复。')
        rewrite_device_refs(after, renames, excluded)


def apply_changes(plan, changes):
    if not isinstance(changes, list) or not changes or len(changes) > 20000:
        raise ValueError('请选择要更新的单元格，每次最多 20000 个。')
    result = deepcopy(plan)
    indexed = {}
    edits = set()
    for change in changes:
        if not isinstance(change, dict) or set(change) != {'sheet', 'id', 'column', 'value'}:
            raise ValueError('单元格更新格式不正确。')
        sheet, key, column, value = (change[k] for k in ('sheet', 'id', 'column', 'value'))
        if not all(isinstance(item, str) for item in (sheet, key, column)):
            raise ValueError('单元格更新格式不正确。')
        table = result['tables'].get(sheet)
        if not table or column not in table['columns']:
            raise ValueError('要编辑的表或字段不存在。')
        if sheet not in indexed:
            indexed[sheet] = {row['id']: row['data'] for row in table['rows']}
        data = indexed[sheet].get(key)
        if data is None or (sheet, key, column) in edits:
            raise ValueError('记录不存在或被重复编辑。')
        edits.add((sheet, key, column))
        value = validate_cell(sheet, column, value)
        if value is None:
            data.pop(column, None)
        else:
            data[column] = value
    reconcile_names(plan, result, edits)
    return result


def effective_device(plan, row):
    policy = plan.get('planning', {})
    role = row.get('Group')
    role_values = policy.get('roles', {}).get(role, {})
    explicit = {key: value for key, value in row.items() if value not in EMPTY}
    return {**policy.get('defaults', {}), **role_values, **explicit}


def materialize(plan, *, compiler=False):
    if 'planning' not in plan:
        return plan
    result = deepcopy(plan)
    table = result['tables']['Devices']
    columns = table['columns']
    for row in table['rows']:
        original = row['data']
        row['data'] = effective_device(plan, original)
        if compiler and original.get('NTP Servers') in EMPTY and row['data'].get('NTP Servers'):
            row['data']['Control Inherited NTP'] = True
        for column in row['data']:
            if column not in columns:
                columns.append(column)
    return result


def validate_planning(policy):
    if not isinstance(policy, dict) or set(policy) - DEFAULT_KEYS:
        raise ValueError('站点规划设置不正确。')
    defaults, roles = policy.get('defaults', {}), policy.get('roles', {})
    if not isinstance(roles, dict) or len(roles) > 256:
        raise ValueError('设备角色设置不正确。')
    for role in roles:
        if not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,62}', role):
            raise ValueError('设备角色设置不正确。')
    for values in [defaults, *roles.values()]:
        if not isinstance(values, dict) or set(values) - set(DEFAULTABLE):
            raise ValueError('公共参数包含未知字段。')
        for field, value in values.items():
            if validate_cell('Devices', field, value) is None:
                raise ValueError('请移除空的公共参数以恢复继承。')
    rules = policy.get('rules', {})
    if not isinstance(rules, dict) or set(rules) - set(RULE_FIELDS.values()):
        raise ValueError('地址分配规则不正确。')
    for key, value in rules.items():
        if key == 'asn_start':
            validate_cell('Devices', 'BGP ASN', value)
        else:
            try:
                if not isinstance(value, str) or '/' not in value:
                    raise ValueError('Missing prefix')
                network = ipaddress.ip_network(value)
                field = next(field for field, rule in RULE_FIELDS.items() if rule == key)
                if FAMILIES.get(field, network.version) != network.version:
                    raise ValueError('Unexpected address family')
            except (TypeError, ValueError) as error:
                raise ValueError('请填写有效的管理或 Loopback 网段。') from error
    pin = policy.get('template')
    if pin is not None and (not isinstance(pin, dict) or set(pin) != {'id','revision','name'} or
                            not isinstance(pin['id'], str) or not isinstance(pin['name'], str) or
                            type(pin['revision']) is not int or pin['revision'] < 1):
        raise ValueError('模板版本不正确。')


def allocate_missing(plan, field, selection):
    key = RULE_FIELDS.get(field)
    rule = plan.get('planning', {}).get('rules', {}).get(key)
    if rule is None:
        raise ValueError('请先在站点默认设置中填写此分配规则。')
    if not isinstance(selection, list) or not selection or any(not isinstance(item, str) for item in selection):
        raise ValueError('请选择要分配地址的设备。')
    target = set(selection)
    rows = sorted(plan['tables']['Devices']['rows'], key=lambda row: (row['data'].get('Hostname') or '', row['id']))
    effective = {row['id']: effective_device(plan, row['data']) for row in rows}
    occupied = set()
    if field == 'BGP ASN':
        occupied.update(int(row[field]) for row in effective.values() if row.get(field) not in EMPTY)
        candidates = ((n, n) for n in range(int(rule), 4294967296))
    else:
        network = ipaddress.ip_network(rule)
        for row in effective.values():
            for column in ('Mgmt IP', 'Mgmt Gateway', 'Mgmt IPv6', 'Mgmt IPv6 Gateway', 'Fabric Loopback', 'VTEP Anycast IP'):
                if row.get(column) not in EMPTY:
                    occupied.add(ipaddress.ip_interface(str(row[column])).ip)
        for field_name in ('Mgmt Gateway', 'Mgmt IPv6 Gateway'):
            default = plan.get('planning', {}).get('defaults', {}).get(field_name)
            if default:
                occupied.add(ipaddress.ip_address(default))
        hosts = network.hosts()
        prefix = network.max_prefixlen if field == 'Fabric Loopback' else network.prefixlen
        candidates = ((address, f'{address}/{prefix}') for address in hosts)
    available = (value for address, value in candidates if address not in occupied)
    changes = []
    for row in rows:
        key = row['id']
        if key in target and effective[key].get(field) in EMPTY:
            value = next(available, None)
            if value is None:
                raise ValueError('分配范围不足，请扩大地址池或调整起始 ASN。')
            changes.append({'sheet': 'Devices', 'id': key, 'column': field, 'value': value})
    return apply_changes(plan, changes) if changes else plan


def plan_diff(before, after):
    """Return changes in stable row order with a count independent of display limits."""
    changes, counts = [], Counter()

    def add(sheet, row, field, previous, value, kind='edit', inherited=None):
        if previous == value:
            return
        counts[kind] += 1
        if len(changes) < DIFF_LIMIT:
            if field == 'Password':
                previous, value = ('••••' if previous else None), ('••••' if value else None)
            item = dict(sheet=sheet, row=row, field=field, before=previous, after=value, kind=kind)
            if inherited:
                item['inherited'] = inherited
            changes.append(item)

    for sheet in dict.fromkeys([*before['tables'], *after['tables']]):
        old, new = ({r['id']: r['data'] for r in plan['tables'].get(sheet, {}).get('rows', ())}
                    for plan in (before, after))
        for key in dict.fromkeys([*old, *new]):
            left, right = old.get(key, {}), new.get(key, {})
            record = right or left
            row = next((str(record[column]) for column in ('Hostname','A Device','VRF','Profile','Group','VLAN ID','BGP Profile')
                        if record.get(column) not in EMPTY), key[:8])
            if sheet == 'P2P':
                row = ' / '.join(str(record.get(column) or '—') for column in ('A Device','A Port','Z Device','Z Port'))
            kind = 'edit' if key in old and key in new else 'add' if key in new else 'remove'
            for field in dict.fromkeys([*left, *right]):
                inherited = None
                if sheet == 'Devices' and kind == 'edit' and field in DEFAULTABLE and left.get(field) != right.get(field):
                    inherited = {}
                    for side, design, data in (('before', before, left), ('after', after, right)):
                        if data.get(field) in EMPTY:
                            value = effective_device(design, data).get(field)
                            if value is not None:
                                inherited[side] = value
                add(sheet, row, field, left.get(field), right.get(field), kind, inherited)
    if before.get('planning') != after.get('planning'):
        old_devices = {row['id']: row['data'] for row in before['tables']['Devices']['rows']}
        for row in after['tables']['Devices']['rows']:
            prior = old_devices.get(row['id'])
            if prior is None:
                continue
            data = row['data']
            left, right = effective_device(before, prior), effective_device(after, data)
            for field in DEFAULTABLE:
                if field not in prior and field not in data:
                    add('Devices', data.get('Hostname', row['id'][:8]), field, left.get(field), right.get(field))
    for key, label in (('settings','站点设置'), ('group_contract','设备组继承规则'), ('planning','公共参数')):
        if before.get(key) != after.get(key):
            if key == 'planning':
                a, b = before.get(key, {}), after.get(key, {})
                for field in ('defaults','roles','rules','template'):
                    add('站点设置', '', field, a.get(field), b.get(field))
            else:
                add('站点设置', '', label, '已配置' if before.get(key) else None, '已更新')
    return {'changes': changes, 'total': sum(counts.values()), 'counts': dict(counts)}
