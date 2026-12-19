"""Resolve Control MLAG keepalives from a single, live AIR management snapshot."""
from collections import Counter
from ipaddress import IPv4Address

from .air_network import AIR_OOB
from .web_identity import AccessError


CLAG_STATUS = 'sudo -n clagctl'


def mlag_retry_delay(expected, verification):
    """Allow a single convergence window only for observed MLAG init-delay."""
    delay = 0
    for node in verification['nodes']:
        checks = node.get('checks', [])
        if not any(c.get('command') == CLAG_STATUS and c.get('passed')
                   and c.get('mlag_initializing') for c in checks):
            continue
        config = expected[node['node']]['verification_config']['mlag']
        try:
            seconds = int(config.get('init-delay', 180))
        except (ValueError, TypeError):
            seconds = 180
        delay = max(delay, min(seconds, 900))
    return delay


def mlag_peers(expected):
    """Resolve the selected peerlink members, including remapped ports and breakout lanes."""
    members = {}
    for name, item in expected.items():
        if item.get('network_mode') != 'control' or item.get('role') != 'switch':
            continue
        config = item.get('verification_config') or {}
        if config.get('mlag', {}).get('state') != 'enabled':
            continue
        ports = config.get('interface', {}).get('peerlink', {}).get('bond', {}).get('member')
        if not isinstance(ports, dict) or not ports:
            raise AccessError(409, f'{name} 的 MLAG peerlink 缺少成员端口。')
        members[name] = set(ports)

    ends = {}
    peers = {}
    for name, ports in members.items():
        for link in expected[name].get('links', []):
            port = link['interface']
            if port not in ports:
                continue
            peer, remote = link['peer'], link['peer_interface']
            if (peer == name or remote not in members.get(peer, ()) or
                    (name, port) in ends or peers.get(name, peer) != peer):
                raise AccessError(409, f'{name} 的 MLAG peerlink 对端不唯一或接线不匹配。')
            peers[name] = peer
            ends[name, port] = peer, remote
    for name, ports in members.items():
        for port in ports:
            other = ends.get((name, port))
            if not other or ends.get(other) != (name, port):
                raise AccessError(409, f'{name} 的 MLAG peerlink 双向接线不完整。')
    return peers


def bind_mlag_backups(expected, snapshot):
    """Bind the per-run verification baseline. Never modify the saved AIR bundle."""
    peers = mlag_peers(expected)
    if not peers:
        return {}
    addresses = {}
    leases = Counter()
    for node in snapshot['nodes']:
        eth0 = (node.get('management_interfaces') or {}).get('eth0') or {}
        ip = eth0.get('ip')
        if isinstance(ip, str):
            leases[ip] += 1
        name = node['name']
        if name not in peers:
            continue
        try:
            address = IPv4Address(ip) if isinstance(ip, str) else None
        except ValueError:
            address = None
        if (name in addresses or address is None or address not in AIR_OOB or
                address in (AIR_OOB.network_address, AIR_OOB.broadcast_address)):
            raise AccessError(409, f'{name} 的 AIR eth0 地址无效，无法设置 MLAG 备用地址。')
        addresses[name] = str(address)
    for name in peers:
        if name not in addresses or leases[addresses[name]] != 1:
            raise AccessError(409, f'{name} 的 AIR eth0 地址缺失或重复，无法设置 MLAG 备用地址。')
    backups = {name: addresses[peer] for name, peer in peers.items()}
    for name, ip in backups.items():
        expected[name]['verification_config']['mlag']['backup'] = {ip: {'vrf': 'mgmt'}}
    return backups


def inject_mlag_backups(files, backups):
    """Preserve saved commands. Include the effective backup in the per-node retry digest."""
    for name, ip in backups.items():
        path = f'nv-set/{name}.sh'
        lines = files.get(path, '').splitlines()
        if not lines or lines[-1] != 'nv config apply -y' or lines.count('nv config apply -y') != 1:
            raise AccessError(409, f'{name} 的 AIR 下发脚本缺少唯一的 MLAG 提交点。')
        # NVUE permits exactly one backup. A previous deployment may have used a
        # different DHCP lease. Only remove a stale AIR OOB address in vrf mgmt.
        prefix = [line for line in lines[:-1] if not line.startswith('nv set mlag backup ')]
        prefix.extend([
            """old_backup=$(nv config show -o commands | awk '$1=="nv" && $2=="set" && $3=="mlag" && $4=="backup" && $6=="vrf" && $7=="mgmt" {print $5}')""",
            r'if [[ "$old_backup" =~ ^192\.168\.200\.[0-9]{1,3}$ && "$old_backup" != ' + ip + ' ]]; then',
            '    nv unset mlag backup "$old_backup"',
            'fi',
            f'nv set mlag backup {ip} vrf mgmt',
            lines[-1],
        ])
        files[path] = '\n'.join(prefix) + '\n'
