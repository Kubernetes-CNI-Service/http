"""Control AIR Ubuntu endpoints on an untagged access port or an LACP bond."""
import base64
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
import re
import shlex

import yaml

from .air_network import AIR_OOB
from .web_identity import AccessError


CONTROL_NETWORK = IPv4Network('10.0.0.0/8')
_THIS_NETWORK = IPv4Network('0.0.0.0/8')
_OOB_CONFLICT = '测试终端的数据网段或静态路由与 AIR 管理网段 192.168.200.0/24 重叠。'
_INVALID_TERMINAL = 'Control 测试终端的主机名、数据接口或 IPv4 路由规划无效。'


def normalize_route_policy(policy=None):
    """Normalize a Control lab policy, including pre-policy selections."""
    if policy is None:
        policy = {}
    if (not isinstance(policy, dict) or set(policy) - {'enabled', 'prefixes'}
            or not isinstance(policy.get('enabled', True), bool)):
        raise AccessError(400, 'Control 测试终端的路由策略无效，请检查启用开关和 IPv4 网段列表。')
    enabled = policy.get('enabled', True)
    values = policy.get('prefixes', [str(CONTROL_NETWORK)])
    prefixes = set()
    try:
        if not isinstance(values, list) or len(values) > 64 or (enabled and not values):
            raise ValueError
        for value in values:
            if not isinstance(value, str) or not re.fullmatch(r'[0-9.]+/[0-9]{1,2}', value.strip()):
                raise ValueError
            prefix = IPv4Network(value.strip(), strict=True)
            if not prefix.prefixlen:
                raise ValueError
            _address(str(prefix.network_address))
            prefixes.add(prefix)
    except ValueError:
        raise AccessError(400, '请为测试终端填写 1–64 个有效的 IPv4 网络前缀，例如 10.0.0.0/8。不能使用默认路由。') from None
    if any(prefix.overlaps(AIR_OOB) for prefix in prefixes):
        raise AccessError(400, _OOB_CONFLICT)
    return dict(enabled=enabled, prefixes=[str(prefix) for prefix in sorted(prefixes)])


def _address(value):
    if not isinstance(value, str):
        raise ValueError
    address = IPv4Address(value)
    if (address in _THIS_NETWORK or address.is_loopback or address.is_multicast
            or address.is_link_local or address.is_reserved):
        raise ValueError
    return address


def _host_routes(terminal, address, policy):
    network = address.network
    if network.overlaps(AIR_OOB):
        raise AccessError(400, _OOB_CONFLICT)
    unusable = {network.network_address, network.broadcast_address} if network.prefixlen < 31 else set()
    if not 1 <= network.prefixlen <= 31 or address.ip in unusable:
        raise ValueError
    gateway = terminal.get('gateway', '')
    if gateway != '':
        gateway = _address(gateway)
        if gateway not in network or gateway in unusable or gateway == address.ip:
            raise ValueError
    destinations = set()
    for target in terminal.get('targets', []):
        ip = _address(target['address'])
        if ip == address.ip or ip in unusable:
            raise ValueError
        if target['kind'] == 'routed':
            if not gateway or ip in network:
                raise ValueError
            destinations.add(ip)
        elif target['kind'] == 'gateway':
            if ip != gateway:
                raise ValueError
        elif target['kind'] != 'peer' or ip not in network:
            raise ValueError
    if not policy['enabled'] or not gateway:
        return []
    if any(ip in AIR_OOB for ip in destinations):
        raise AccessError(400, _OOB_CONFLICT)
    # Keep the connected subnet on-link. Only add host routes for selected
    # cross-VLAN peers that are not already covered by a configured prefix.
    prefixes = [IPv4Network(value) for value in policy['prefixes']]
    routes = [dict(to=str(prefix), via=str(gateway))
              for prefix in prefixes if not prefix.subnet_of(network)]
    routes.extend(dict(to=f'{ip}/32', via=str(gateway))
                  for ip in sorted(destinations) if not any(ip in prefix for prefix in prefixes))
    return routes


def plan_terminal_routes(terminal, policy=None):
    """Build the expected data routes from the VLAN gateway, never the OOB gateway."""
    policy = normalize_route_policy(policy)
    try:
        address = IPv4Interface(terminal['address'])
        if str(address) != terminal['address']:
            raise ValueError
        _address(str(address.ip))
        return _host_routes(terminal, address, policy)
    except AccessError:
        raise
    except (KeyError, TypeError, ValueError):
        raise AccessError(400, _INVALID_TERMINAL) from None


def _network(terminal, routes):
    interface = terminal['interface']
    ports = terminal['attachments']
    if (not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}', terminal['hostname'])
            or interface not in ('eth1', 'bond0') or not isinstance(ports, list) or not ports
            or (interface == 'eth1' and len(ports) != 1)):
        raise ValueError
    address = IPv4Interface(terminal['address'])
    # Only data NICs get networkd settings. No renderer or routing defaults for eth0.
    def settings():
        return {'renderer': 'networkd', 'dhcp4': False, 'dhcp6': False, 'accept-ra': False,
                'link-local': [], 'optional': True, 'ignore-carrier': True}

    ethernets = {f'eth{i+1}': settings() for i in range(len(ports))}
    network = dict(version=2, ethernets=ethernets)
    if interface == 'bond0':
        data = dict(settings(), interfaces=list(ethernets),
                    parameters={'mode': '802.3ad', 'lacp-rate': 'fast', 'mii-monitor-interval': 100})
        network['bonds'] = {interface: data}
    else:
        data = ethernets[interface]
    data['addresses'] = [str(address)]
    if routes:
        data['routes'] = routes
    return network, [str(address.network), *(route['to'] for route in routes)]


# Check before touching the guest. On an overlapping management subnet, even an
# ordinary connected route can divert the current SSH session to the data NIC.
_OOB_CHECK = """import ipaddress, json, subprocess, sys
networks = [ipaddress.ip_network(value) for value in sys.argv[1:]]
for nic in json.loads(subprocess.check_output(['ip', '-j', '-4', 'addr', 'show', 'dev', 'eth0'])):
    for addr in nic.get('addr_info', []):
        oob = ipaddress.ip_interface(f"{addr['local']}/{addr['prefixlen']}").network
        if any(oob.overlaps(net) for net in networks):
            raise SystemExit('Control endpoint data routes overlap the AIR management subnet')
"""


def build_terminal_config(terminal, policy=None):
    """Return the route plan and the two guest artifacts generated from it."""
    planned = plan_terminal_routes(terminal, policy)
    try:
        network, routes = _network(terminal, planned)
    except (KeyError, TypeError, ValueError):
        raise AccessError(400, _INVALID_TERMINAL) from None
    content = yaml.safe_dump({'network': network}, sort_keys=False)
    encoded = base64.b64encode(content.encode()).decode()
    devices = [*network['ethernets'], *network.get('bonds', {})]
    commands = [
        '#!/bin/bash', 'set -euo pipefail',
        f"[[ $(hostname) == {shlex.quote(terminal['hostname'])} ]]",
        "python3 - " + ' '.join(routes) + " <<'SPX_OOB_CHECK'", _OOB_CHECK.rstrip(), 'SPX_OOB_CHECK',
        'install -d -m 700 /var/backups/spx-air',
        'backup_dir=$(mktemp -d /var/backups/spx-air/terminal.XXXXXXXX)',
        'cp -a /etc/netplan "$backup_dir/netplan"',
        'file=/etc/netplan/90-spx-control-terminal.yaml',
        f"printf '%s' {encoded} | base64 --decode > \"$backup_dir/terminal.yaml\"",
        'install -m 600 "$backup_dir/terminal.yaml" "$file"',
        'if ! netplan generate; then',
        '    if [[ -f "$backup_dir/netplan/${file##*/}" ]]; then',
        '        cp -a "$backup_dir/netplan/${file##*/}" "$file"',
        '    else',
        '        mv "$file" "$backup_dir/invalid.yaml"',
        '    fi',
        '    exit 1',
        'fi',
    ]
    if 'bonds' in network:
        # Let networkd create bond0 with the intended mode, not a pre-created default bond.
        commands.append('modprobe bonding max_bonds=0')
    commands.extend([
        'networkctl reload',
        'deadline=$((SECONDS + 20))',
        'for nic in ' + ' '.join(devices) + '; do',
        '    until busctl --timeout=1s call org.freedesktop.network1 /org/freedesktop/network1 '
        'org.freedesktop.network1.Manager GetLinkByName s "$nic" >/dev/null 2>&1; do',
        '        if (( SECONDS >= deadline )); then',
        '            echo "AIR data interface $nic did not register with systemd-networkd" >&2',
        '            exit 1',
        '        fi',
        '        sleep 0.2',
        '    done',
        'done',
        'networkctl reconfigure ' + ' '.join(devices),
        'deadline=$((SECONDS + 20))',
        f"until ip -o -4 addr show dev {terminal['interface']} | awk '{{print $4}}' | grep -Fxq {terminal['address']}; do",
        '    if (( SECONDS >= deadline )); then',
        '        echo "AIR test endpoint IPv4 address did not appear" >&2',
        '        exit 1',
        '    fi',
        '    sleep 0.2',
        'done',
        '',
    ])
    return planned, content, '\n'.join(commands)


def terminal_config(terminal, policy=None):
    """Return persistent Netplan YAML and its standalone, data-only setup script."""
    _, content, script = build_terminal_config(terminal, policy)
    return content, script
