"""Build a Control AIR lab from the immutable workbook and rendered site NVUE."""
from __future__ import annotations

from collections import defaultdict
from contextlib import closing
from dataclasses import dataclass
from hashlib import sha256
import json
import os
import re
from zipfile import BadZipFile

from openpyxl import load_workbook

from .air_control_config import adapt_switch, prune_peers, read_switch
from .air_control_terminals import terminal_inventory, select_terminals, shutdown
from .air_ports import NATIVE_TEMPLATE, native_manifest_ports, native_switch_ports
from .air_terminal_host import build_terminal_config, normalize_route_policy
from .air_topology import estimated_resources, finalize_bundle, port_order, simulation_manifest, switch_files
from .site_network import legacy
from .site_network.engine import records
from .web_identity import AccessError

ADAPTATIONS = [
    '按所选站点版本的 P2P 与 Interface 连接设备。生产端口和 breakout 子端口映射为 Cumulus VX 普通端口。',
    'AIR 独立管理 eth0，使用 DHCP。跳过交换机专用管理口接线，不复制生产管理地址、账号和密码。',
    '仅保留接入仿真的交换机端口及对应邻居。未选交换机或外部路由器不参与 BGP 验证。',
    '外部端点以 Ubuntu 模拟，仅启用数据接口，不模拟 BMC、存储或防火墙业务，也不推断 IP。',
    '不下发生产服务、DHCP 中继、生产管理地址、ACL、QoS、Telemetry 或硬件专用设置。',
    'MLAG 备用地址在下发和验证时使用 AIR 对端的 eth0 IPv4 地址。',
]


@dataclass(frozen=True)
class Endpoint:
    name: str
    port: str
    label: str
    split: int | None = None


def _check_name(name):
    if (not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}', name)
            or name.lower() == 'localhost' or name.lower().startswith('oob-mgmt-')):
        raise AccessError(400, '所选节点名称无效或与 AIR 管理节点冲突，请检查站点规划。')


def _port_map(book):
    ports = defaultdict(dict)
    for number, row in records(book, 'Interface'):
        parent = legacy.text(row.get('Cumulus Parent Interface'))
        members = legacy.text(row.get('Member Source Ports'))
        if not parent or not members:
            continue
        parents = legacy.expand_parent_interfaces(parent, number)
        breakout = legacy.normalize_breakout(row.get('Breakout')) or legacy.normalize_breakout(row.get('Suggested Breakout'))
        ports[row['Managed Device']].update(legacy.source_port_mappings(parents, members, breakout, number, parent))
    return ports


def _resolve(device, mappings, label, number):
    # BorderLeaf uses 1/N for swpN, even when an old Interface sheet groups it under swp1.
    split = None
    port = legacy.direct_interface_fallback(label) if legacy.is_border_leaf(device) else None
    if not port:
        intent = mappings.get(label)
        if intent:
            port = intent['parent']
            if intent['breakout']:
                split = int(intent['breakout'][1:])
                port = legacy.breakout_member_interface(port, label, intent['breakout'])
        else:
            port = legacy.direct_interface_fallback(label)
    if not port:
        raise AccessError(400, f'P2P 第 {number} 行无法解析交换机接口，请检查 Interface 映射。')
    return port, split


def _read_source(root):
    workbook = root / 'input' / 'Inventory Input.xlsx'
    try:
        report = json.loads((root / 'site-report.json').read_text(encoding='utf-8'))
        if sha256(workbook.read_bytes()).hexdigest() != report['inputs_sha256'][workbook.name]:
            raise AccessError(409, 'Control 来源工作簿与生成记录不一致，请重新生成整站配置。')
        with closing(load_workbook(workbook, read_only=True, data_only=True, keep_links=False)) as book:
            devices = {legacy.text(row['Hostname']): row for _, row in records(book, 'Devices')
                       if legacy.text(row.get('Hostname'))}
            ports = _port_map(book)
            cables = list(records(book, 'P2P'))
        if not devices or set(devices) != {d['hostname'] for d in report['devices']}:
            raise ValueError
        for name in devices:
            _check_name(name)
            if not (root / 'result' / 'nvue' / (name + '.yaml')).is_file():
                raise ValueError
    except AccessError:
        raise
    except (OSError, ValueError, KeyError, TypeError, BadZipFile):
        raise AccessError(409, 'Control 来源缺少完整的站点工作簿或 NVUE 配置，请重新生成整站配置。') from None

    hosts = defaultdict(set)
    links = []
    skipped = 0
    for number, row in cables:
        pair = [(legacy.text(row.get(end + ' Device')), legacy.text(row.get(end + ' Port'))) for end in 'AZ']
        if (not all(n for n, _ in pair) or not any(n in devices for n, _ in pair)
                or any(n in devices and (not p or legacy.is_management_port(p)) for n, p in pair)):
            skipped += 1
            continue
        endpoints = []
        for name, label in pair:
            if name in devices:
                port, split = _resolve(devices[name], ports[name], label, number)
            else:
                # A host's worksheet label (often "eth0" or "MGT") is a cable
                # label, never the name of a NIC to change inside the AIR guest.
                port, split = str(number), None
                hosts[name].update('switch:' + n for n, _ in pair if n in devices)
            endpoints.append(Endpoint(name, port, label or '—', split))
        links.append((number, endpoints))

    switches = [dict(key='switch:' + n, hostname=n, role='switch', group=d.get('Group'),
                     loopback=d.get('Fabric Loopback'), asn=d.get('BGP ASN')) for n,d in devices.items()]
    external = [dict(key='host:' + n, hostname=n, role='host', switch_keys=sorted(keys)) for n,keys in sorted(hosts.items())]
    catalog = dict(network_mode='control', switches=switches, hosts=external, planes=[],
                   max_nodes=int(os.environ.get('SPX_AIR_MAX_NODES', '64')), adaptations=list(ADAPTATIONS),
                   excluded_rows=skipped)
    return catalog, links


def _terminal_options(root, catalog, cables):
    originals = {}
    for switch in catalog['switches']:
        name = switch['hostname']
        originals[name] = read_switch(root / 'result' / 'nvue' / (name + '.yaml'), name)
    try:
        catalog['terminal_ports'], reserved = terminal_inventory(catalog, cables, originals)
    except (AttributeError, TypeError, ValueError, KeyError):
        raise AccessError(409, '无法从此站点版本解析测试端口，请检查 Access VLAN、Native VLAN、Bond 和 SVI 配置。') from None
    return originals, reserved


def control_catalog(root):
    catalog, cables = _read_source(root)
    _terminal_options(root, catalog, cables)
    return catalog


def _selected(root, catalog, cables, selection):
    if not isinstance(selection, dict) or set(selection) - {'terminals', 'route_policy'} != {'switches','hosts'}:
        raise AccessError(400, 'Control 仿真按设备选择，不使用 Plane 或 SU 规模参数。')
    for field in ('switches', 'hosts'):
        values = selection[field]
        if (not isinstance(values, list) or len(values) > 512 or not all(isinstance(k, str) for k in values)
                or len(set(values)) != len(values) or set(values) - {n['key'] for n in catalog[field]}):
            raise AccessError(400, '请选择此 Control 站点版本中的设备，不能重复选择。')
    requests = selection.get('terminals', [])
    limit = catalog['max_nodes']
    if not isinstance(requests, list) or len(requests) > min(512, limit):
        raise AccessError(400, '请检查测试终端列表及仿真规模上限。')
    originals, terminals = {}, {}
    if requests:
        originals, reserved = _terminal_options(root, catalog, cables)
        terminals = select_terminals(requests, catalog['terminal_ports'], reserved, selection['hosts'])
    chosen = set(selection['switches'])
    hosts = {h['hostname']:h for h in catalog['hosts'] if h['key'] in selection['hosts']}
    hosts.update(terminals)
    for host in hosts.values():
        chosen.update(host['switch_keys'])
    switches = {s['hostname']:s for s in catalog['switches'] if s['key'] in chosen}
    if not switches or len(switches) + len(hosts) + 2 > limit:
        raise AccessError(400, f'请选择交换机；含管理节点的仿真规模上限为 {limit}。')
    for name in hosts:
        _check_name(name)
    if len({n.lower() for n in (*switches, *hosts)}) != len(switches) + len(hosts):
        raise AccessError(400, 'AIR 节点名称不能仅以大小写区分。')
    return switches, hosts, terminals, originals


def _wire(cables, switches, hosts, terminals, native):
    ports = {name:{} for name in (*switches, *hosts)}
    selected = []
    replacements = {m['row']: name for name,t in terminals.items() for m in t['attachments']}
    if len(replacements) != sum(len(t['attachments']) for t in terminals.values()):
        raise AccessError(400, '测试终端与已选设备重复占用接线，请移除冲突的设备。')
    for number, pair in cables:
        if number in replacements:
            # Replace only the endpoint on these specific frozen cable rows.
            # No other NICs, services or management connections follow it.
            terminal = terminals[replacements[number]]
            pair = [Endpoint(terminal['hostname'], str(number), e.label)
                    if e.name == terminal['source_host'] else e for e in pair]
        if any(e.name not in ports for e in pair):
            continue
        if pair[0].name == pair[1].name:
            raise AccessError(400, f'P2P 第 {number} 行两端是同一台交换机。')
        for endpoint in pair:
            local = ports[endpoint.name]
            if endpoint.port in local:
                raise AccessError(400, f'P2P 第 {number} 行重复占用 {endpoint.name} 的 {endpoint.port}。')
            local[endpoint.port] = endpoint
        selected.append(pair)

    mapping, listing, splits = {}, [], {}
    for name, endpoints in ports.items():
        switch = name in switches
        if switch and native:
            splits[name] = {p: endpoint.split for p, endpoint in endpoints.items()}
        prefix = 'swp' if switch else 'eth'
        mapping[name] = {}
        for i, port in enumerate(sorted(endpoints, key=port_order if switch else int), 1):
            label = endpoints[port].label
            target = port if switch and native else prefix + str(i)
            mapping[name][port] = target
            listing.append(dict(node=name, source_port=port if switch else label,
                                source_label=label, air_port=target))
    links = [[dict(node=e.name, interface=mapping[e.name][e.port]) for e in pair] for pair in selected]
    return mapping, listing, links, splits


def _shutdown(configs, endpoint):
    interfaces = configs.get(endpoint['node'], {}).get('interface', {})
    return shutdown(interfaces.get(endpoint['interface'], {}))


def build_control_lab(root, selection, profile, name, port_mode='flat'):
    if port_mode not in ('flat', 'breakout'):
        raise AccessError(400, '请选择 AIR breakout 或普通端口映射。')
    native = port_mode == 'breakout'
    if not isinstance(name, str) or not 1 <= len(name.strip()) <= 100 or any(ord(c) < 32 for c in name):
        raise AccessError(400, '仿真名称需要为 1–100 个字符。')
    catalog, cables = _read_source(root)
    switches, hosts, terminals, originals = _selected(root, catalog, cables, selection)
    route_policy = normalize_route_policy(selection.get('route_policy'))
    mapping, listing, links, splits = _wire(cables, switches, hosts, terminals, native)
    notices = catalog['adaptations']
    if terminals:
        notices[3] = '测试终端使用独立的 Ubuntu 数据接口。普通外部终端只模拟接线。测试不会修改 AIR 管理路由或站点生产配置。'
        if any(not t['gateway'] for t in terminals.values()):
            notices.append('部分测试终端没有可用的网关，仅测试同 VLAN 互通。无 IPv4 网段的 VLAN 使用临时测试子网。')
        if any(not t['targets'] for t in terminals.values()):
            notices.append('部分测试终端没有 Ping 目标。可在同一 VLAN 再添加一个测试终端。')
    configs, layouts = {}, {}
    if native:
        notices[0] = '使用 AIR SN5610 模板保留所选链路的原始端口号，仅拆分已选链路涉及的父口。未接线的同组子端口保留，跳过链路检查。'
        notices.append('Breakout 由 AIR 在首次启动前配置；虚拟机不下发物理速率与拆分命令，不验证 ASIC 或 200G/400G 性能。')
    for node in switches:
        source = root / 'result' / 'nvue' / (node + '.yaml')
        original = originals.get(node) or read_switch(source, node)
        if native:
            layouts[node] = native_switch_ports(node, original.get('interface', {}), mapping[node],
                                                 control_splits=splits[node])
        configs[node], warnings = adapt_switch(original, node, mapping[node])
        notices.extend(warnings)
    notices.extend(prune_peers(configs, links))
    for terminal in terminals.values():
        for index, member in enumerate(terminal['attachments'], 1):
            node, port = member['node'], member['port']
            member.update(air_port=mapping[node][port], host_port=f'eth{index}')
            interfaces = configs[node]['interface']
            interface = interfaces[member['air_port']]
            if terminal['interface'] == 'bond0':
                interface = next((v for v in interfaces.values()
                                  if member['air_port'] in v.get('bond', {}).get('member', {})), None)
                if not interface:
                    raise AccessError(409, '无法从此站点版本解析测试端口，请检查 Access VLAN、Native VLAN、Bond 和 SVI 配置。')
            interface['description'] = 'to_' + terminal['hostname']
    files, nodes, expected = {}, {}, {}
    for node, ports in mapping.items():
        interfaces = [dict(name=p) for p in ports.values()]
        item = dict(network_mode='control', links=[])
        if node in switches:
            switch_files(files, node, configs[node])
            nodes[node] = dict(os=profile['switch_image'], cpu=2, memory=4096, storage=20, interfaces=interfaces)
            if native:
                nodes[node].update(native_manifest_ports(layouts[node]))
            meta = switches[node]
            item.update(role='switch', group=meta['group'], loopback=meta['loopback'], asn=meta['asn'],
                        verification_config=configs[node])
            if not ports:
                notices.append(f'{node}: 未选中相连的设备，仅验证单机配置。')
        else:
            nodes[node] = dict(os=profile['host_image'], cpu=1, memory=1024, storage=10, interfaces=interfaces)
            item.update(role='host')
            if node in terminals:
                item['terminal'] = terminals[node]
                # Linux 802.3ad needs speed and duplex on each member. AIR's
                # virtio NICs can report both as unknown on Ubuntu.
                if terminals[node].get('nic_model'):
                    nodes[node]['advanced'] = dict(nic_model=terminals[node]['nic_model'])
                routes, content, script = build_terminal_config(terminals[node], route_policy)
                terminals[node]['routes'] = routes
                files[f'hosts-netplan/{node}.yaml'] = content
                files[f'hosts/{node}.sh'] = script
            else:
                files[f'hosts/{node}.sh'] = '#!/bin/bash\nset -euo pipefail\n' + ''.join(
                    f'ip link set dev {port} up\n' for port in ports.values())
        expected[node] = item
    host_links = admin_down_links = 0
    topology = []
    for a,b in links:
        host_links += a['node'] in hosts or b['node'] in hosts
        topology.append(dict(source=a['node'], target=b['node'], source_port=a['interface'], target_port=b['interface']))
        down = _shutdown(configs, a) or _shutdown(configs, b)
        admin_down_links += down
        for local,peer in ((a,b),(b,a)):
            link = dict(interface=local['interface'], peer=peer['node'], peer_interface=peer['interface'],
                        peer_role=expected[peer['node']]['role'])
            if down:
                link['admin_down'] = True
                if _shutdown(configs, local):
                    link['local_admin_down'] = True
            expected[local['node']]['links'].append(link)
    if admin_down_links:
        notices.append(f'源配置中有 {admin_down_links} 条链路的端口已关闭。保留关闭状态，检查端口存在及管理状态，不要求链路 UP。')

    report = dict(name=name.strip(), network_mode='control', port_mode=port_mode, switch_image=profile['switch_image'],
        counts=dict(switches=len(switches), hosts=len(hosts), nodes=len(nodes)+2,
                    fabric_links=len(links)-host_links, host_links=host_links),
        added_switches=sorted(n for n,s in switches.items() if s['key'] not in selection['switches']),
        resources=estimated_resources(nodes), adaptations=notices, port_mapping=listing, route_policy=route_policy,
        isolated_switches=[n for n in switches if not mapping[n]], admin_down_links=admin_down_links,
        excluded_rows=catalog['excluded_rows'], omitted_links=len(cables)-len(links),
        topology=dict(nodes=[dict(id=node, name=node, role=data['role'], group=data.get('group'),
            loopback=data.get('loopback'), asn=data.get('asn')) for node,data in expected.items()], links=topology))
    if terminals:
        report['terminals'] = list(terminals.values())
        report['counts']['terminals'] = len(terminals)
        for vertex in report['topology']['nodes']:
            terminal = terminals.get(vertex['id'])
            if terminal:
                vertex.update(terminal=True, address=terminal['address'], vlan=terminal['vlan'])
    if native:
        files['port-plan.json'] = json.dumps(dict(version=1, mode='breakout', nodes=layouts), indent=2)
        report.update(port_template=NATIVE_TEMPLATE,
                      breakout_ports=[dict(node=n, model=spec['model'], **g)
                                      for n, spec in layouts.items() for g in spec['ports']],
                      direct_ports=[dict(node=n, port=port) for n, spec in layouts.items() for port in spec['direct']])
    manifest = simulation_manifest(name.strip(), nodes, links)
    return finalize_bundle(report, files, manifest, expected, [])
