"""Default hostname formats provided by the user.

Leaf identity has separate Rail ID and within-Rail Leaf index components.
"""
import re
from functools import lru_cache
from ipaddress import IPv4Interface
from string import Formatter
from .management import resolve_management
from .network_modes import network_mode


DEFAULT_TEMPLATES = {
    'host': 'gb-su{su_id:02d}-r{rack_id:02d}-h{host_in_rack:02d}',
    'leaf': 'leaf-p{plane_id}-su{su_id:02d}-r{rail_id}-{leaf_in_rail}',
    'spine': 'spine-p{plane_id}-s{spine_id:02d}',
    'superspine': 'ssp-p{plane_id}-g{ssp_group_id:02d}-s{superspine_id:02d}',
}
ROLE_FIELDS = {
    'host': ('su_id', 'rack_id', 'global_rack_id', 'host_id', 'host_in_rack'),
    'leaf': ('plane_id', 'su_id', 'rail_id', 'leaf_in_rail', 'leaf_id', 'switch_id'),
    'spine': ('plane_id', 'spine_id', 'switch_id'),
    'superspine': ('plane_id', 'ssp_group_id', 'superspine_id', 'switch_id'),
}
# Saved designs may already use global_rack_id as a custom string.
RESERVED_FIELDS = {'role'}.union(*ROLE_FIELDS.values()) - {'global_rack_id'}
_HOSTNAME = re.compile(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?')
_TEMPLATE_FIELD = re.compile(r'([a-z][a-z0-9_]*)(?:([+-])([0-9]{1,6}))?')


@lru_cache(maxsize=128)
def _template_parts(role, template, variable_keys):
    location = 'naming.templates.' + role
    if not isinstance(template, str) or not 1 <= len(template) <= 256:
        raise ValueError(location + ' 必须为 1–256 个字符的命名模板')
    try:
        parts = tuple(Formatter().parse(template))
    except ValueError:
        raise ValueError(location + ' 的花括号不匹配') from None
    numeric_fields = set(ROLE_FIELDS[role]) - set(variable_keys)
    allowed = numeric_fields | set(variable_keys) | {'role'}
    compiled = []
    for literal, expression, fmt, conversion in parts:
        if not re.fullmatch(r'[A-Za-z0-9-]*', literal) or conversion:
            raise ValueError(location + ' 只支持字母、数字、连字符和命名占位符')
        if expression is None:
            compiled.append((literal, None, fmt, 0))
            continue
        match = _TEMPLATE_FIELD.fullmatch(expression)
        if not match:
            raise ValueError(location + ' 的变量仅支持 {name}、{id+1} 或 {id-1:02d}，偏移量为 0–999999 的整数')
        field, sign, amount = match.groups()
        if field not in allowed:
            raise ValueError(location + ' 使用了未知或不适用的变量：' + (field or '<empty>'))
        if sign and field not in numeric_fields:
            raise ValueError(location + ' 仅设备数字编号支持偏移：' + field)
        if fmt and (field not in numeric_fields or
                    not re.fullmatch(r'd|0[1-9]d|010d', fmt)):
            raise ValueError(location + ' 的数字格式仅支持 d 或 01d–010d')
        offset = int(amount or 0) * (-1 if sign == '-' else 1)
        compiled.append((literal, field, fmt, offset))
    return tuple(compiled)


def template_hostname(naming, role, fields):
    variables = naming.get('variables', {})
    template = naming.get('templates', {}).get(role, DEFAULT_TEMPLATES[role])
    parts = _template_parts(role, template, tuple(sorted(variables)))
    values = {**fields, **variables, 'role': role}
    rendered = []
    for literal, field, fmt, offset in parts:
        rendered.append(literal)
        if field is None:
            continue
        value = values[field]
        if field in ROLE_FIELDS[role] and field not in variables:
            value += offset
            if value < 0:
                raise ValueError('naming.templates.' + role + ' 的编号偏移结果不能小于 0：' + field)
        rendered.append(format(value, fmt))
    return ''.join(rendered)


def _host_fields(spec, su_id, host_id):
    rack_id, host_in_rack = divmod(host_id, spec.hosts_per_rack)
    racks_per_su = (spec.hosts_per_su + spec.hosts_per_rack - 1) // spec.hosts_per_rack
    global_rack_id = (su_id - spec.size.su_id_start) * racks_per_su + rack_id
    return dict(su_id=su_id, rack_id=rack_id, global_rack_id=global_rack_id,
                host_id=host_id, host_in_rack=host_in_rack)


def _host_records(spec):
    return (_host_fields(spec, su, host)
            for su in range(spec.size.su_id_start, spec.size.su_id_start + spec.size.su_count_per_plane)
            for host in range(spec.hosts_per_su))


def default_hostnames(spec):
    """Names from role templates, before individual Excel/YAML overrides."""
    return {
        'switches': {d['hostname']: template_hostname(spec.naming, d['role'], d)
                     for d in spec.size.to_plan().device_plan()['devices']},
        'hosts': {host_hostname(h['su_id'], h['rack_id'], h['host_in_rack']):
                  template_hostname(spec.naming, 'host', h) for h in _host_records(spec)},
    }


def number(name, value):
    if type(value) is not int or value < 0:
        raise ValueError(f'{name} 必须为非负整数')
    return value


def leaf_hostname(plane_id, su_id, rail_id, leaf_in_rail=0):
    for name, value in [('plane_id', plane_id), ('su_id', su_id),
                        ('rail_id', rail_id), ('leaf_in_rail', leaf_in_rail)]:
        number(name, value)
    return f'leaf-p{plane_id}-su{su_id:02d}-r{rail_id}-{leaf_in_rail}'


def spine_hostname(plane_id, spine_id):
    number('plane_id', plane_id)
    number('spine_id', spine_id)
    return f'spine-p{plane_id}-s{spine_id:02d}'


def host_hostname(su_id, rack_id, host_index):
    for name, value in [('su_id', su_id), ('rack_id', rack_id), ('host_index', host_index)]:
        number(name, value)
    return f'gb-su{su_id:02d}-r{rack_id:02d}-h{host_index:02d}'


def host_device(spec, su_id, host_id):
    fields = _host_fields(spec, su_id, host_id)
    key = host_hostname(su_id, fields['rack_id'], fields['host_in_rack'])
    name = spec.naming.get('hosts', {}).get(key)
    return dict(device_key=key, hostname=name if name is not None else template_hostname(spec.naming, 'host', fields),
                **fields)


def switch_devices(spec):
    plan = spec.size.to_plan()
    devices = plan.device_plan()['devices']
    management = resolve_management(spec)
    underlay_family = network_mode(spec.network_mode).underlay_family(spec)
    for device in devices:
        key = device['hostname']
        device['device_key'] = key
        name = spec.naming.get('switches', {}).get(key)
        device['hostname'] = name if name is not None else template_hostname(spec.naming, device['role'], device)
        device['management'] = management[key]
        if underlay_family.name == 'ipv6':
            device['router_id'] = device['loopback'].split('/')[0]
        override = spec.devices.get(key, {}).get('loopback')
        if override is not None and underlay_family.loopback_subnets:
            subnet = underlay_family.loopback_subnets[device['plane_id']]
            address = IPv4Interface(override).ip
            if address not in subnet or address in (subnet.network_address, subnet.broadcast_address):
                raise ValueError(f'{key}：Loopback 必须是所属 Plane 子网 {subnet} 内的可用地址')
        device['loopback'] = override if override is not None else underlay_family.loopback(plan, device)
    loopbacks = {}
    management_addresses = {address.split('/')[0] for settings in management.values()
                            for address in (settings['ip'], settings['gateway']) if address}
    for device in devices:
        loopback = device['loopback']
        key = device['device_key']
        if loopback in loopbacks:
            raise ValueError(f'集群内 Loopback 地址重复：{loopbacks[loopback]} / {key} / {loopback}')
        if (spec.loopback_pool is not None or underlay_family.loopback_subnets or
                'loopback' in spec.devices.get(key, {})) and loopback.split('/')[0] in management_addresses:
            raise ValueError(f'{key}：Loopback 与管理地址冲突：{loopback}')
        loopbacks[loopback] = key
    return devices


def validate_naming(spec):
    naming = spec.naming
    if not isinstance(naming, dict) or set(naming) - {'switches', 'hosts', 'variables', 'templates'}:
        raise ValueError('naming 只接受 variables / templates / switches / hosts。')
    variables, templates = naming.get('variables', {}), naming.get('templates', {})
    if not isinstance(variables, dict) or len(variables) > 32:
        raise ValueError('naming.variables 必须为最多 32 个自定义变量的映射')
    for key, value in variables.items():
        if not isinstance(key, str) or not re.fullmatch(r'[a-z][a-z0-9_]{0,31}', key) or key in RESERVED_FIELDS:
            raise ValueError('命名变量名需为小写字母开头的 1–32 位字母、数字或下划线，且不能覆盖设备属性：' + str(key))
        if not isinstance(value, str) or not re.fullmatch(r'[A-Za-z0-9-]{1,32}', value):
            raise ValueError('naming.variables.' + key + ' 必须为 1–32 位字母、数字或连字符')
    if not isinstance(templates, dict) or set(templates) - set(DEFAULT_TEMPLATES):
        raise ValueError('naming.templates 只接受 host / leaf / spine / superspine。')
    # Use actual starting IDs so subtracting a valid nonzero start is supported.
    examples = {'host': next(_host_records(spec)),
                'superspine': dict.fromkeys(ROLE_FIELDS['superspine'], 0)}
    for device in spec.size.to_plan().device_plan()['devices']:
        examples.setdefault(device['role'], device)
    for role in DEFAULT_TEMPLATES:
        template = templates.get(role, DEFAULT_TEMPLATES[role])
        # Validate unused reserved roles too, without creating any devices.
        if not isinstance(template, str):
            raise ValueError('naming.templates.' + role + ' 必须为 1–256 个字符的命名模板')
        _template_parts(role, template, tuple(sorted(variables)))
        example = template_hostname(naming, role, examples[role])
        if not _HOSTNAME.fullmatch(example):
            raise ValueError('naming.templates.' + role + ' 生成的主机名需为 1–63 位字母、数字或连字符，且首尾为字母或数字。')
    defaults = default_hostnames(spec)
    used = set()
    for kind, generated in defaults.items():
        aliases = naming.get(kind, {})
        if not isinstance(aliases, dict):
            raise ValueError('naming.' + kind + ' 必须为默认名称到自定义名称的映射。')
        unknown = set(aliases) - set(generated)
        if unknown:
            raise ValueError('naming 中的设备不存在：' + str(next(iter(unknown))))
        for key, generated_name in generated.items():
            name = aliases.get(key, generated_name)
            if not isinstance(name, str) or not _HOSTNAME.fullmatch(name):
                raise ValueError('主机名需为 1–63 位字母、数字或连字符，且首尾为字母或数字。')
            if name.lower() in used:
                raise ValueError('主机名重复：' + name)
            used.add(name.lower())


def naming_preview(spec, devices=None):
    devices = devices if devices is not None else switch_devices(spec)
    samples = []
    for role in ('leaf', 'spine'):
        members = [d for d in devices if d['role'] == role]
        chosen = [next(d for d in members if d['plane_id'] == plane)
                  for plane in range(spec.size.fabric.plane_count)] + members[-1:]
        seen = set()
        for d in chosen:
            if d['device_key'] in seen:
                continue
            seen.add(d['device_key'])
            samples.append(dict(role=role, device_key=d['device_key'], hostname=d['hostname'],
                template_hostname=template_hostname(spec.naming, role, d),
                source='override' if d['device_key'] in spec.naming.get('switches', {}) else
                       'template' if role in spec.naming.get('templates', {}) else 'default'))
    su = spec.size.su_id_start
    for su_id, host_id in dict.fromkeys(((su, 0), (su, min(spec.hosts_per_rack, spec.hosts_per_su - 1)),
            (su + spec.size.su_count_per_plane - 1, spec.hosts_per_su - 1))):
        host = host_device(spec, su_id, host_id)
        samples.append(dict(role='host', device_key=host['device_key'], hostname=host['hostname'],
            template_hostname=template_hostname(spec.naming, 'host', host),
            source='override' if host['device_key'] in spec.naming.get('hosts', {}) else
                   'template' if 'host' in spec.naming.get('templates', {}) else 'default'))
    return dict(default_templates=dict(DEFAULT_TEMPLATES), fields=dict(ROLE_FIELDS), samples=samples,
        override_counts={kind: len(spec.naming.get(kind, {})) for kind in ('switches', 'hosts')},
        reserved_examples={'superspine': template_hostname(spec.naming, 'superspine',
                           dict.fromkeys(ROLE_FIELDS['superspine'], 0))})
