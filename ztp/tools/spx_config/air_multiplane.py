"""AIR-only host Bond/ARP adaptation; production addressing is never recalculated."""
import base64
from collections import defaultdict
import ipaddress
import json
import re
import shlex

import yaml

from .web_identity import AccessError


ADAPTATIONS = [
    '多个 Plane 保留硬件多平面的 Host–Leaf IP/MAC，交换机路由与 Overlay 按 Plane 隔离。',
    '同一台 GPU Node 的每个 Rail 使用一个 balance-rr Bond，跨 Plane 成员逐包轮换（packets_per_slave=1）。',
    'Bond 和成员复用源版本的 Host VF MAC；Host 网关与 Leaf 下联均配置持久化静态邻居。',
    'Bond、成员和路由使用 MTU 9000；AIR 管理口 eth0 保留 DHCP。',
    '这是 AIR 的逐包分担实验；成员计数器作为观测记录，不等同于真实 XPlane 故障处理或硬件性能。',
]


def planes_for(selection):
    if not isinstance(selection, dict) or set(selection) not in (
            {'plane','switches','hosts'}, {'planes','switches','hosts'}):
        raise AccessError(400, '请选择 Plane、交换机和 GPU Nodes。')
    planes = selection.get('planes') if 'planes' in selection else [selection['plane']]
    if (not isinstance(planes,list) or not 1<=len(planes)<=4
            or any(type(p) is not int or not 0<=p<=3 for p in planes) or len(set(planes))!=len(planes)):
        raise AccessError(400, '请选择 1–4 个不同的 Plane（0–3）。')
    return sorted(planes)


def prepare_links(links, planes, mac_rows, models):
    """Join the frozen MAC plan and reject asymmetric Rail ownership before writing anything."""
    by_endpoint = {(r['leaf'],r['leaf_port']):r for r in mac_rows}
    groups = defaultdict(list)
    host_names = defaultdict(set)
    for row in links:
        planned = by_endpoint.get((row['leaf'],row['leaf_port']),{})
        original = models[row['leaf']]['config']['interface'][row['leaf_port']]
        for key,fallback in (('vf_mac',None),('leaf_mac',original.get('link',{}).get('mac-address'))):
            value = row.get(key) or planned.get(key) or fallback
            if not isinstance(value,str) or not re.fullmatch(r'(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}',value) or int(value[:2],16)&1:
                raise AccessError(400, '多 Plane AIR 需要来源版本中完整的 Host VF 与 Leaf MAC 规划。')
            row[key] = value.lower()
            if planned.get(key) and planned[key].lower()!=row[key]:
                raise AccessError(400, 'MAC 规划表与 Host 接线表不一致，请重新生成来源版本。')
        if original.get('link',{}).get('mac-address','').lower()!=row['leaf_mac']:
            raise AccessError(400, 'Leaf MAC 规划与源设备配置不一致，请重新生成来源版本。')
        groups[(int(row['su_id']),int(row['host_id']),int(row['rail_id']))].append(row)
        host_names[(int(row['su_id']),int(row['host_id']))].add(row['host'])
    if any(len(names)!=1 for names in host_names.values()):
        raise AccessError(400, '同一 GPU Node 跨 Plane 的主机名不一致。')
    for group in groups.values():
        if sorted(int(r['plane']) for r in group)!=planes:
            raise AccessError(400, '所选 GPU Node 的每个 Rail 必须连接全部已选 Plane，且每 Plane 仅连接一台 Leaf。')
        for key in ('host_ip','leaf_ip','leaf_mac','vf_mac','tenant','vni'):
            if len({r.get(key) for r in group})!=1:
                raise AccessError(400, '同一 Host/Rail 跨 Plane 的 IP、MAC 或 Tenant 规划不一致。')


def host_bond_config(hostname, links):
    groups = defaultdict(list)
    for row in sorted(links,key=lambda r:(int(r['rail_id']),int(r['plane']))):
        groups[int(row['rail_id'])].append(row)
    ethernets,bonds,dropins,expected_bonds,addresses,neighbors = {},{},{},[],[],[]
    for rail,group in sorted(groups.items()):
        bond = 'bond'+str(rail)
        first = group[0]
        address = ipaddress.ip_interface(first['host_ip'])
        gateway = first['leaf_ip'].split('/')[0]
        members = [r['air_host_port'] for r in group]
        for row in group:
            row['air_l3_port'] = bond
            ethernets[row['air_host_port']] = dict(dhcp4=False,dhcp6=False,mtu=9000,
                **{'ignore-carrier':True,'macaddress':first['vf_mac']})
        bonds[bond] = dict(interfaces=members,dhcp4=False,dhcp6=False,mtu=9000,macaddress=first['vf_mac'],
            addresses=[str(address)],routes=[dict(to=str(ipaddress.ip_network(f'{address.ip}/{prefix}',strict=False)),via=gateway)
                for prefix in (18,16)],parameters={'mode':'balance-rr','mii-monitor-interval':100},
            **{'ignore-carrier':True})
        # systemd 249 (Ubuntu 22.04) supports both drop-ins. Avoid requiring Netplan >=0.106.
        dropins[f'10-netplan-{bond}.netdev.d/90-spx-air.conf'] = '[Bond]\nPacketsPerSlave=1\n'
        dropins[f'10-netplan-{bond}.network.d/90-spx-air.conf'] = f"[Neighbor]\nAddress={gateway}\nLinkLayerAddress={first['leaf_mac']}\n"
        addresses.append(dict(interface=bond,address=str(address),gateway=gateway))
        neighbors.append(dict(interface=bond,address=gateway,lladdr=first['leaf_mac']))
        expected_bonds.append(dict(interface=bond,rail_id=rail,address=str(address),gateway=gateway,leaf_mac=first['leaf_mac'],mode='balance-rr',packets_per_slave=1,miimon=100,
            mac=first['vf_mac'],mtu=9000,members=[dict(interface=r['air_host_port'],plane=int(r['plane']),leaf=r['leaf'],
                leaf_port=r['leaf_port']) for r in group]))
    document = dict(network=dict(version=2,renderer='networkd',ethernets=ethernets,bonds=bonds))
    content = yaml.safe_dump(document,sort_keys=False)
    encoded = base64.b64encode(content.encode()).decode()
    commands = ['#!/bin/bash','set -euo pipefail',f'[[ $(hostname) == {shlex.quote(hostname)} ]]',
        'install -d -m 700 /var/backups/spx-air',
        'backup_dir=$(mktemp -d /var/backups/spx-air/multiplane.XXXXXXXX)',
        'cp -a /etc/netplan "$backup_dir/netplan"',
        'cp -a /etc/systemd/network "$backup_dir/networkd"',
        f"printf '%s' {shlex.quote(encoded)} | base64 --decode > /etc/netplan/90-spx-host-ipv4.yaml",
        'chmod 600 /etc/netplan/90-spx-host-ipv4.yaml']
    for path,text in dropins.items():
        folder=path.split('/')[0]
        commands.extend(['install -d -m 755 /etc/systemd/network/'+folder,
            f"printf '%s' {shlex.quote(base64.b64encode(text.encode()).decode())} | base64 --decode > /etc/systemd/network/{path}"])
    commands.extend(['netplan generate','modprobe bonding','networkctl reload'])
    # A netdev can exist in sysfs before networkd has registered its link over D-Bus.
    commands.extend([
        'bond_deadline=$((SECONDS + 15))',
        'for bond in ' + ' '.join(bonds) + '; do',
        '    until [[ -d /sys/class/net/$bond/bonding ]] &&',
        '        busctl --timeout=1s call org.freedesktop.network1 /org/freedesktop/network1 \\',
        '            org.freedesktop.network1.Manager GetLinkByName s "$bond" >/dev/null 2>&1; do',
        '        if (( SECONDS >= bond_deadline )); then',
        '            printf \'AIR Bond %s did not register with systemd-networkd\\n\' "$bond" >&2',
        '            exit 1',
        '        fi',
        '        sleep 0.2',
        '    done',
        'done',
    ])
    # Existing netdevs retain their kernel settings across a reload.
    for bond in bonds:
        commands.append(f"printf '1\\n' > /sys/class/net/{bond}/bonding/packets_per_slave")
    commands.extend(['networkctl reconfigure '+' '.join([*ethernets,*bonds]),
                     'sysctl -w net.ipv4.conf.all.rp_filter=0'])
    sysctls=['net.ipv4.conf.all.rp_filter=0']+[f'net.ipv4.conf.{port}.rp_filter=0' for port in [*ethernets,*bonds]]
    commands.extend([f'sysctl -w {shlex.quote(value)}' for value in sysctls[1:]])
    commands.append("printf '%s\\n' "+' '.join(shlex.quote(v) for v in sysctls)+' > /etc/sysctl.d/90-spx-air.conf')
    for entry in neighbors:
        commands.append(f"ip -4 neigh replace {entry['address']} lladdr {entry['lladdr']} nud permanent dev {entry['interface']}")
    # A bad kernel/image should fail explicitly instead of reporting a half-applied Bond as ready.
    check = '''import json,subprocess,sys,time
expected=json.loads(sys.argv[1])
for attempt in range(30):
    links={i['ifname']:i for i in json.loads(subprocess.check_output(['ip','-j','-d','link','show']))}
    good=True
    for bond in expected:
        actual=links.get(bond['interface'],{})
        settings=actual.get('linkinfo',{}).get('info_data',{})
        good=good and settings.get('mode')=='balance-rr' and settings.get('packets_per_slave')==1 and actual.get('address')==bond['mac']
        for member in bond['members']:
            port=links.get(member['interface'],{})
            good=good and port.get('master')==bond['interface'] and port.get('address')==bond['mac']
    if good: break
    time.sleep(.2)
else: raise SystemExit('AIR Bond mode, member mapping or MAC did not settle')
'''
    commands.extend(['python3 - '+shlex.quote(json.dumps(expected_bonds))+" <<'SPX_VERIFY_BOND'",check.rstrip(),'SPX_VERIFY_BOND',''])
    return content,'\n'.join(commands),dict(role='host',addresses=addresses,bonds=expected_bonds,static_neighbors=neighbors),dropins
