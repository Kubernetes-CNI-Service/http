"""Production port layout for AIR. Physical breakout is owned by AIR before boot."""
import json
import re

from .web_identity import AccessError


def breakout_group(interfaces, parent):
    """Select a physical port and its lanes without including adjacent ports."""
    return [i for i in interfaces
            if i.name == parent or re.fullmatch(re.escape(parent)+r's\d+', i.name)]


def breakout_matches(interfaces, group):
    """Legacy AIR breakout returns null split; the complete lane set still applies.

    The split field is populated only for platform-port-map interfaces. A value
    supplied by AIR must agree with the plan; null never excuses missing lanes,
    extra lanes, a remaining parent, or a non-data interface.
    """
    siblings = breakout_group(interfaces, group['parent'])
    return (len(siblings) == len(group['subports'])
            and {i.name for i in siblings} == set(group['subports'])
            and all(str(i.interface_type) == 'DATA_PLANE_INTF'
                    and (i.split is None or str(i.split).rstrip('x') == str(group['split']))
                    for i in siblings))


def resolve_inventory(actual, expected):
    """Require the exact business nodes; AIR chooses names/counts for its OOB fabric."""
    nodes = {n.name:n for n in actual}
    if len(nodes) != len(actual):
        raise AccessError(409, 'AIR 返回了重复的节点名称，已停止 breakout 配置。')
    management = {'oob-mgmt-server':[], 'oob-mgmt-switch':[]}
    data = set()
    for node in actual:
        category = str(node.category)
        if category == 'OOB_SERVER':
            management['oob-mgmt-server'].append(node)
        elif category == 'OOB_SWITCH':
            management['oob-mgmt-switch'].append(node)
        else:
            data.add(node.name)
    missing, extra = set(expected)-data, data-set(expected)
    if missing or extra:
        raise AccessError(409, 'AIR 业务节点与方案不匹配：缺少 '+', '.join(sorted(missing)[:8])+
                          '；多出 '+', '.join(sorted(extra)[:8])+'。')
    if len(management['oob-mgmt-server']) != 1 or not management['oob-mgmt-switch']:
        raise AccessError(409, 'AIR 管理网络尚未就绪或管理服务器数量异常，已停止 breakout 配置。')
    return nodes, management


NATIVE_TEMPLATE = 'SN5610'


def _physical_splits(name, interfaces):
    """Read the rendered NVUE parent layout, including compact swpN-M ranges."""
    physical = {}
    for port, config in interfaces.items():
        breakout = config.get('link', {}).get('breakout')
        if breakout is None:
            continue
        match = re.fullmatch(r'swp([1-9]\d*)(?:-([1-9]\d*))?', port)
        if (not match or not isinstance(breakout, dict) or len(breakout) != 1
                or next(iter(breakout)) not in ('2x', '4x')):
            raise AccessError(400, f'{name} / {port} 的 NVUE 拆分配置无效，仅支持 2x 或 4x。')
        first, last = int(match[1]), int(match[2] or match[1])
        if not 1 <= first <= last <= 64:
            raise AccessError(400, f'{name} / {port} 超出 AIR SN5610 模板的 swp1–swp64 范围。')
        for index in range(first, last + 1):
            if index in physical:
                raise AccessError(400, f'{name} / swp{index} 的 NVUE 拆分配置重复。')
            physical[index] = int(next(iter(breakout))[:-1])
    return physical


def native_switch_ports(name, interfaces, connected, *, control_splits=None):
    """E-W requires lanes. Control additionally checks every lane and direct port against Interface."""
    physical = _physical_splits(name, interfaces)
    groups, direct = {}, []
    for port in connected:
        match = re.fullmatch(r'swp([1-9]\d*)(?:s([0-3]))?', port)
        if not match or int(match[1]) > 64:
            raise AccessError(400, f'{name} / {port} 超出 AIR SN5610 模板的 swp1–swp64 范围。')
        factor = physical.get(int(match[1]))
        if control_splits is not None:
            if port not in control_splits or control_splits[port] != factor:
                raise AccessError(400, f'{name} / {port} 的 Interface 与 NVUE 拆分配置不一致，请检查站点版本。')
            if match[2] is None and factor is None:
                direct.append(port)
                continue
        if not factor or match[2] is None or int(match[2]) >= factor:
            raise AccessError(400, f'{name} / {port} 与来源 breakout 规划不匹配。')
        parent = 'swp' + match[1]
        group = groups.setdefault(parent, dict(parent=parent, split=factor,
            subports=[f'{parent}s{i}' for i in range(factor)], connected=[]))
        group['connected'].append(port)
    spec = dict(model=NATIVE_TEMPLATE, ports=sorted(groups.values(), key=lambda g: int(g['parent'][3:])))
    if control_splits is not None:
        spec['direct'] = direct
    return spec


def native_manifest_ports(spec):
    """Uncabled siblings exist in AIR but never enter guest configuration or link checks."""
    interfaces = [dict(name=p, split=str(g['split'])+'x') for g in spec['ports'] for p in g['subports']]
    interfaces.extend(dict(name=p) for p in spec.get('direct', ()))
    return dict(labels=dict(group='SWITCH', model=spec['model']), interfaces=interfaces)


def breakout_plan(source, models, mapping):
    report = json.loads((source / 'report.json').read_text())
    if report.get('target_model') != NATIVE_TEMPLATE:
        raise AccessError(400, 'AIR breakout 当前仅支持来源型号 SN5610。')
    connected = {name: [] for name in models}
    for node, port in mapping:
        if node in connected:
            connected[node].append(port)
    nodes = {name: native_switch_ports(name, data['config']['interface'], connected[name])
             for name, data in sorted(models.items())}
    return dict(version=1, mode='breakout', nodes=nodes)
