"""Derive a small AIR lab from immutable generation artifacts, without renumbering."""
import base64
import copy
import csv
import hashlib
import ipaddress
import json
import os
import re
import shlex
from pathlib import Path

import yaml

from .web_identity import AccessError
from .yaml2nvset import process_nvue_yaml
from .air_multiplane import planes_for, prepare_links, host_bond_config, ADAPTATIONS as MULTIPLANE_ADAPTATIONS
from .air_ports import breakout_plan, native_manifest_ports
from .air_network import source_network


ADAPTATIONS = [
    '保留源交换机 ID、Loopback、ASN 和 /31 地址，缩小范围后不重新编号。',
    '生产 breakout 端口映射为 Cumulus VX 普通端口，并保留映射表。',
    '管理口使用 AIR OOB DHCP；生产管理地址和账号设置不下发。',
    '省略硬件 QoS/RoCE/PFC、AR、WJH、硬件 Telemetry、ACL 和硬件 snippet。',
    '移除未选设备的邻居；Leaf 的 Tenant 汇总及不可达匹配沿用源规划，不随仿真 Host 数量缩小。',
    'Ubuntu Host 使用 Netplan 持久化 /31 地址、/18 Rail 和 /16 集群路由，MTU 9000。',
    'VF MAC 仅保留规划；GPU/RDMA 性能和跨 Plane XPlane 切换不在验证范围。',
    '节点 SSH 就绪后由 AIR Worker 下发配置；虚拟机启动与配置应用分别记录。',
]


def rows(root, name):
    with (Path(root) / name).open(encoding='utf-8-sig', newline='') as stream:
        return list(csv.DictReader(stream))


def switch_key(row):
    role = row['role']
    return f"{role}:{int(row['plane'])}:{int(row['leaf_id'] if role == 'leaf' else row['spine_id'])}"


def host_key(row):
    return f"host:{int(row['su_id'])}:{int(row['host_id'])}"


def catalog(root):
    root = Path(root)
    network = source_network(root)
    switches = [dict(key=switch_key(r), hostname=r['hostname'], role=r['role'],
        plane=int(r['plane']), switch_id=int(r['leaf_id'] if r['role'] == 'leaf' else r['spine_id']),
        su_id=int(r['su_id']) if r.get('su_id') not in (None, '') else None,
        rail_id=int(r['rail_id']) if r.get('rail_id') not in (None, '') else None,
        loopback=r['loopback'], asn=r['asn']) for r in rows(root, 'inventory.csv')
        if r['role'] in ('leaf', 'spine') and (root / 'models' / (r['hostname'] + '.json')).is_file()]
    available = {r['hostname'] for r in switches}
    keys_by_name = {r['hostname']: r['key'] for r in switches}
    host_links = rows(root, 'host-wiring.csv')
    positions = {r['leaf']: r for r in host_links}
    for switch in switches:
        if switch['role'] != 'leaf':
            continue
        # Existing generation archives do not include SU/Rail in inventory.csv.
        position = positions.get(switch['hostname'])
        if position is None:
            position = json.loads((root / 'models' / (switch['hostname'] + '.json')).read_text())
        switch.update(su_id=int(position['su_id']), rail_id=int(position['rail_id']))
    hosts = {}
    for r in host_links:
        if r['leaf'] not in available:
            continue
        h = hosts.setdefault(host_key(r), dict(key=host_key(r), hostname=r['host'], role='host',
            su_id=int(r['su_id']), host_id=int(r['host_id']), planes=set(), leaf_keys={}))
        h['planes'].add(int(r['plane']))
        connected = h['leaf_keys'].setdefault(str(int(r['plane'])), [])
        if keys_by_name[r['leaf']] not in connected:
            connected.append(keys_by_name[r['leaf']])
    return dict(switches=switches, hosts=[dict(h, planes=sorted(h['planes'])) for h in hosts.values()],
                network_mode=network.mode,
                ra_version=network.ra_version, cumulus_version=network.cumulus_version,
                switch_image=network.switch_image_override,
                planes=sorted({s['plane'] for s in switches}),
                max_nodes=int(os.environ.get('SPX_AIR_MAX_NODES', '64')),
                adaptations=network.adaptations(ADAPTATIONS))


def port_order(port):
    match = re.fullmatch(r'swp(\d+)(?:s(\d+))?', port)
    if not match:
        raise AccessError(400, '源配置包含不支持的交换机端口。')
    return tuple(int(x or 0) for x in match.groups())


def host_config(hostname, links):
    interfaces = {}
    for r in links:
        address, peer = ipaddress.ip_interface(r['host_ip']), ipaddress.ip_interface(r['leaf_ip'])
        interfaces[r['air_host_port']] = dict(dhcp4=False, dhcp6=False, mtu=9000,
            **{'ignore-carrier': True, 'addresses': [str(address)], 'routes': [
                dict(to=str(ipaddress.ip_network(f'{address.ip}/{prefix}', strict=False)), via=str(peer.ip))
                for prefix in (18, 16)]})
    document = dict(network=dict(version=2, renderer='networkd', ethernets=interfaces))
    content = yaml.safe_dump(document, sort_keys=False)
    encoded = base64.b64encode(content.encode()).decode()
    # Only data NICs are reconfigured; AIR owns eth0 DHCP, DNS and default route.
    script = '\n'.join([
        '#!/bin/bash', 'set -euo pipefail',
        f'[[ $(hostname) == {shlex.quote(hostname)} ]]',
        'install -d -m 700 /var/backups/spx-air',
        'cp -a /etc/netplan /var/backups/spx-air/netplan-$(date +%s%N)',
        f"printf '%s' {shlex.quote(encoded)} | base64 --decode > /etc/netplan/90-spx-host-ipv4.yaml",
        'chmod 600 /etc/netplan/90-spx-host-ipv4.yaml', 'netplan generate', 'networkctl reload',
        'networkctl reconfigure ' + ' '.join(sorted(interfaces)),
        'sysctl -w net.ipv4.conf.all.rp_filter=0',
        *[f'sysctl -w net.ipv4.conf.{i}.rp_filter=0' for i in interfaces],
        "printf '%s\\n' 'net.ipv4.conf.all.rp_filter=0' " + ' '.join(
            shlex.quote(f'net.ipv4.conf.{i}.rp_filter=0') for i in interfaces) +
            ' > /etc/sysctl.d/90-spx-air.conf', ''])
    return content, script


def switch_files(files, name, cfg):
    document = [{'set': cfg}]
    files[f'configs/{name}.yaml'] = yaml.safe_dump(document, sort_keys=False)
    files[f'nv-set/{name}.sh'] = '#!/bin/bash\nset -euo pipefail\n' + '\n'.join(process_nvue_yaml(document)) + '\nnv config apply -y\n'


def simulation_manifest(simulation_name, nodes, links):
    return dict(name=simulation_name, format='JSON', content=dict(nodes=nodes, links=links,
        oob={'nodes': {'oob-mgmt-server': {},'oob-mgmt-switch': {}}},
        services=[dict(node='oob-mgmt-server', interface='eth0', node_port=22,
                       service_type='SSH', name='spx-management')]))


def estimated_resources(nodes):
    return dict(cpu=sum(n['cpu'] for n in nodes.values()) + 6,
                memory_mib=sum(n['memory'] for n in nodes.values()) + 6144,
                storage_gb=sum(n['storage'] for n in nodes.values()) + 20,
                oob_estimated=True)


def finalize_bundle(report, files, manifest, expected, host_links):
    files['simulation.json'] = json.dumps(manifest, indent=2)
    files['expected.json'] = json.dumps(expected, indent=2)
    files['host-links.json'] = json.dumps(host_links, indent=2)
    files['adaptations.json'] = json.dumps(report, indent=2)
    report['digest'] = hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest()
    return report, files


def build_lab(root, selection, profile, name, port_mode='flat'):
    """Return only lab-safe files. Neither AAA secrets nor source snippets enter the bundle."""
    if port_mode not in ('flat', 'breakout'):
        raise AccessError(400, '请选择 AIR breakout 或普通端口映射。')
    native = port_mode == 'breakout'
    planes = planes_for(selection)
    multi = len(planes)>1
    if not isinstance(name, str) or not 1 <= len(name.strip()) <= 100 or any(ord(c) < 32 for c in name):
        raise AccessError(400, '仿真名称需要为 1–100 个字符。')
    simulation_name = name.strip()
    for key in ('switches', 'hosts'):
        if (not isinstance(selection[key], list) or len(selection[key]) > 512
                or not all(isinstance(v, str) for v in selection[key])):
            raise AccessError(400, '节点选择格式不正确。')
    plane = planes[0]
    source = Path(root)
    network = source_network(source)
    switch_image = network.switch_image_override or profile['switch_image']
    inventory = rows(source, 'inventory.csv')
    all_switches = {switch_key(r): r for r in inventory
        if r['role'] in ('leaf', 'spine') and (source / 'models' / (r['hostname'] + '.json')).is_file()}
    chosen_keys = set(selection['switches'])
    if chosen_keys - all_switches.keys():
        raise AccessError(400, '选择的交换机不在来源配置中。')
    if any(int(all_switches[k]['plane']) not in planes for k in chosen_keys):
        raise AccessError(400, '选择的交换机不属于已选 Plane。')
    all_host_links = rows(source, 'host-wiring.csv')
    host_keys = set(selection['hosts'])
    host_links = [dict(r) for r in all_host_links if host_key(r) in host_keys and int(r['plane']) in planes]
    if any({host_key(r) for r in host_links if int(r['plane'])==p} != host_keys for p in planes):
        raise AccessError(400, '选择的 GPU Node 必须存在于全部已选 Plane。')
    by_name = {r['hostname']: k for k, r in all_switches.items()}
    for r in host_links:
        if r['leaf'] not in by_name:
            raise AccessError(400, '来源样本未包含 GPU Node 所需 Leaf，请先生成完整 Plane 的配置。')
        chosen_keys.add(by_name[r['leaf']])
    switches = {all_switches[k]['hostname']: all_switches[k] for k in sorted(chosen_keys)}
    max_nodes = int(os.environ.get('SPX_AIR_MAX_NODES', '64'))
    if not switches or len(switches) + len(host_keys) + 2 > max_nodes:
        raise AccessError(400, f'请选择交换机；含管理节点的仿真规模上限为 {max_nodes}。')
    models = {n: json.loads((source / 'models' / (n + '.json')).read_text()) for n in switches}
    leaves = {n for n, r in switches.items() if r['role'] == 'leaf'}
    spines = set(switches) - leaves
    for p in planes:
        if not any(int(switches[n]['plane'])==p for n in leaves) or not any(int(switches[n]['plane'])==p for n in spines):
            raise AccessError(400, '每个已选 Plane 至少需要一台 Leaf 和一台 Spine。')
        if network.requires_overlay and not any(
                int(switches[n]['plane'])==p and models[n].get('overlay_participant') for n in spines):
            raise AccessError(400, '每个已选 Plane 至少选择一台参与 EVPN Overlay 的 Spine。')
    if multi and len({m['loopback'] for m in models.values()})!=len(models):
        raise AccessError(400, '多 Plane AIR 要求交换机 Loopback 在集群中唯一，请重新生成来源版本。')
    if multi:
        mac_rows = rows(source,'host-vf-macs.csv') if (source/'host-vf-macs.csv').is_file() else []
        prepare_links(host_links,planes,mac_rows,models)
    fabric = [dict(r) for r in rows(source, 'wiring.csv') if r['leaf'] in leaves and r['spine'] in spines]
    if any(int(switches[r['leaf']]['plane'])!=int(switches[r['spine']]['plane']) for r in fabric):
        raise AccessError(400, 'AIR Fabric 接线不能跨 Plane。')
    if {r['leaf'] for r in fabric} != leaves or {r['spine'] for r in fabric} != spines:
        raise AccessError(400, '选择的节点存在未连接的交换机。')
    mapping = {}
    for name in sorted(switches):
        down = sorted({r['leaf_port'] for r in host_links if r['leaf'] == name}, key=port_order)
        uplinks = sorted({r['leaf_port'] for r in fabric if r['leaf'] == name}, key=port_order)
        spine_down = sorted({r['spine_port'] for r in fabric if r['spine'] == name}, key=port_order)
        for i, port in enumerate(down + uplinks + spine_down, 1):
            mapping[name, port] = port if native else f'swp{i}'
    port_plan = breakout_plan(source, models, mapping) if native else None
    rails = sorted({int(r['rail_id']) for r in all_host_links})
    for r in host_links:
        r['source_leaf_port'] = r['leaf_port']
        r['leaf_port'] = mapping[r['leaf'], r['leaf_port']]
        r['air_host_port'] = (f"eth{planes.index(int(r['plane']))*len(rails)+rails.index(int(r['rail_id']))+1}"
                              if multi else f"eth{int(r['rail_id']) + 1}")
        if multi:
            r['air_l3_port'] = f"bond{int(r['rail_id'])}"
    for r in fabric:
        for role in ('leaf', 'spine'):
            r[f'source_{role}_port'] = r[f'{role}_port']
            r[f'{role}_port'] = mapping[r[role], r[f'{role}_port']]
    files, nodes, expected = {}, {}, {}
    aggregates = []
    for name, model in models.items():
        original = model['config']
        cfg = {k: copy.deepcopy(original[k]) for k in ('router', 'vrf', 'nve', 'evpn') if k in original}
        network.adapt_router(cfg['router'])
        cfg['system'] = dict(hostname=name, **{'ssh-server': {'state': 'enabled'}})
        if model['role'] == 'leaf' and original.get('system', {}).get('lldp', {}).get('unreachable-prefix'):
            cfg['system']['lldp'] = dict(tlv={'egress-policy': {'unreachable-prefix': {'state': 'enabled'}}},
                **{'unreachable-prefix': copy.deepcopy(original['system']['lldp']['unreachable-prefix'])})
        cfg['interface'] = {'lo': copy.deepcopy(original['interface']['lo']),
            'eth0': dict(type='eth', vrf='mgmt', ipv4={'dhcp-client': {'state': 'enabled'}})}
        for (node, port), target in mapping.items():
            if node != name:
                continue
            iface = copy.deepcopy(original['interface'][port])
            for k in ('qos', 'telemetry', 'router'):
                iface.pop(k, None)
            iface['link'] = {k: v for k, v in iface.get('link', {}).items() if k in ('state', 'mtu', 'mac-address')}
            if not iface['link']:
                del iface['link']
            cfg['interface'][target] = iface
        bgp = cfg['vrf']['default']['router']['bgp']
        original_peers = original['vrf']['default']['router']['bgp']['neighbor']
        peers, peer_details = {}, {}
        for r in fabric:
            if name not in (r['leaf'], r['spine']):
                continue
            local, other = ('leaf', 'spine') if name == r['leaf'] else ('spine', 'leaf')
            address = r[other + '_ip'].split('/')[0]
            peers[address] = copy.deepcopy(original_peers[address])
            peers[address]['description'] = f"to_{r[other]}_{r[other + '_port']}"
            peer_details[address] = dict(node=r[other], interface=r[local + '_port'],
                peer_interface=r[other + '_port'], kind='underlay', asn=models[r[other]]['asn'])
            cfg['interface'][r[local + '_port']]['description'] = peers[address]['description']
        for peer_name, peer in models.items():
            if int(switches[peer_name]['plane'])!=int(switches[name]['plane']):
                continue
            ip = peer['loopback'].split('/')[0]
            if ip in original_peers and original_peers[ip].get('peer-group') == 'overlay':
                peers[ip] = copy.deepcopy(original_peers[ip])
                peer_details[ip] = dict(node=peer_name, interface='lo', peer_interface='lo', kind='overlay', asn=peer['asn'])
        bgp['neighbor'] = peers
        # Preserve each Leaf's source allocation in its actual routing domain.
        # Only selected links shrink; aggregate ranges never follow the AIR Host count.
        if model['role'] == 'leaf':
            for tenant, vrf in cfg['vrf'].items():
                if tenant == 'mgmt' or tenant == 'default' and network.requires_overlay:
                    continue
                af = vrf.get('router', {}).get('bgp', {}).get('address-family', {})
                aggregates.extend(dict(leaf=name, tenant=tenant, aggregate=prefix)
                    for prefix in af.get('ipv4-unicast', {}).get('aggregate-route', {}))
        for r in host_links:
            if r['leaf'] == name:
                cfg['interface'][r['leaf_port']]['description'] = f"to_{r['host']}_{r['air_host_port']}"
                if multi:
                    cfg['interface'][r['leaf_port']]['neighbor'] = {'ipv4':{
                        r['host_ip'].split('/')[0]:{'lladdr':{r['vf_mac']:{'state':'permanent'}}}}}
        switch_files(files, name, cfg)
        nodes[name] = dict(os=switch_image, cpu=2, memory=4096, storage=20,
            interfaces=[dict(name=p) for (n, _), p in mapping.items() if n == name])
        if native:
            nodes[name].update(native_manifest_ports(port_plan['nodes'][name]))
        expected[name] = dict(role=model['role'], loopback=model['loopback'], asn=model['asn'],
            network_mode=network.mode, ra_version=network.ra_version, cumulus_version=network.cumulus_version,
            verification_config={**{k:copy.deepcopy(cfg[k]) for k in ('router','vrf','interface','nve','evpn') if k in cfg},
                **({'system':{'lldp':copy.deepcopy(cfg['system']['lldp'])}} if cfg['system'].get('lldp') else {})},
            plane_loopbacks=sorted(m['loopback'] for n,m in models.items() if switches[n]['plane']==switches[name]['plane']),
            peer_details=peer_details,
            peers=sorted(peers), overlay_peers=sorted(ip for ip,p in peers.items() if p.get('peer-group')=='overlay'),
            bfd_peers=sorted(ip for ip, p in peers.items()
                if bgp.get('peer-group', {}).get(p.get('peer-group'), {}).get('bfd', {}).get('profile')))
        if not network.requires_overlay:
            expected[name]['host_address_pool'] = network.host_pool
            expected[name]['host_prefixes'] = sorted({
                str(ipaddress.ip_interface(r['host_ip']).network) for r in host_links
                if int(r['plane']) == int(switches[name]['plane'])})
        if multi:
            expected[name].update(plane=int(switches[name]['plane']),static_neighbors=[
                dict(interface=r['leaf_port'],address=r['host_ip'].split('/')[0],lladdr=r['vf_mac'])
                for r in host_links if r['leaf']==name])
    for hostname in sorted({r['host'] for r in host_links}):
        local = [r for r in host_links if r['host'] == hostname]
        if multi:
            netplan,script,host_expected,dropins = host_bond_config(hostname,local)
            for path,content in dropins.items():
                files[f'hosts-networkd/{hostname}/{path}'] = content
        else:
            netplan, script = host_config(hostname, local)
            host_expected = dict(role='host', addresses=[dict(interface=r['air_host_port'],
                address=r['host_ip'], gateway=r['leaf_ip'].split('/')[0]) for r in local])
        files[f'hosts/{hostname}.sh'] = script
        files[f'hosts-netplan/{hostname}.yaml'] = netplan
        nodes[hostname] = dict(os=profile['host_image'], cpu=1, memory=1024, storage=10,
            interfaces=[dict(name=r['air_host_port']) for r in local])
        expected[hostname] = host_expected
    links = [[dict(node=r['leaf'], interface=r['leaf_port']), dict(node=r['spine'], interface=r['spine_port'])] for r in fabric]
    links.extend([dict(node=r['leaf'], interface=r['leaf_port']), dict(node=r['host'], interface=r['air_host_port'])] for r in host_links)
    endpoints = [(e['node'], e['interface']) for link in links for e in link]
    if len(endpoints) != len(set(endpoints)):
        raise AccessError(400, '一个 AIR 接口被重复接线。')
    for r in fabric + host_links:
        a = ipaddress.ip_interface(r['leaf_ip'])
        b = ipaddress.ip_interface(r['spine_ip'] if 'spine' in r else r['host_ip'])
        if a.network != b.network or a.ip == b.ip or a.network.prefixlen != 31:
            raise AccessError(400, '源配置 /31 地址对不正确。')
    manifest = simulation_manifest(simulation_name, nodes, links)
    adaptations = network.adaptations(ADAPTATIONS, MULTIPLANE_ADAPTATIONS if multi else None)
    report = dict(name=simulation_name, plane=plane, network_mode=network.mode,
        ra_version=network.ra_version, cumulus_version=network.cumulus_version, switch_image=switch_image,
        counts=dict(leaves=len(leaves), spines=len(spines), hosts=len(host_keys),
                    nodes=len(nodes) + 2, fabric_links=len(fabric), host_links=len(host_links)),
        resources=estimated_resources(nodes),
        added_switches=[all_switches[k]['hostname'] for k in sorted(chosen_keys - set(selection['switches']))],
        adaptations=adaptations,
        host_aggregates=aggregates,
        port_mapping=[dict(node=n, source_port=p, air_port=target) for (n, p), target in sorted(mapping.items())])
    if multi:
        report.update(planes=planes,plane_count=len(planes),mode='multi-plane-bond-rr',
            host_bonds=[dict(host=n,**bond) for n,e in expected.items() for bond in e.get('bonds',[])])
    if native:
        report.update(port_mode='breakout', breakout_ports=[dict(node=n, model=p['model'], **g)
            for n,p in port_plan['nodes'].items() for g in p['ports']])
        report['adaptations'] = list(report['adaptations'])
        report['adaptations'][1] = '使用 AIR SN5610 breakout，保留源子端口名称；未接线的同组子端口保留，不作为链路 UP 校验对象。'
        report['adaptations'].append('Breakout 由 AIR 在首次启动前配置；虚拟机不下发物理速率与拆分命令，不验证 ASIC 或 200G/400G 性能。')
        files['port-plan.json'] = json.dumps(port_plan, indent=2)
    report['topology'] = dict(nodes=[dict(id=n, name=n, role=e['role'],
        **({'plane':int(switches[n]['plane'])} if multi and n in switches else {}),
        loopback=e.get('loopback'), asn=e.get('asn'),
        overlay_participant=bool(e.get('overlay_peers')),
        su_id=models[n].get('su_id') if n in models else next(int(r['su_id']) for r in host_links if r['host']==n),
        rail_id=models[n].get('rail_id') if n in models else None) for n,e in expected.items()],
        links=[dict(source=a['node'],target=b['node'],source_port=a['interface'],target_port=b['interface'])
               for a,b in links])
    return finalize_bundle(report, files, manifest, expected, host_links)
