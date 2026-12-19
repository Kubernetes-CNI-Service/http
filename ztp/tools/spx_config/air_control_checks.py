"""Read-only checks for the selected Control links and adapted Cumulus VX configuration."""
import json
import re
import shlex
from ipaddress import IPv4Address, IPv4Interface, IPv4Network

from .air_checks import HOST_SNAPSHOTS, SWITCH_SNAPSHOTS, capture_configurations, differences
from .air_control_mlag import CLAG_STATUS
from .site_network.engine import vlan_ids


OUT_OF_SCOPE = [
    'External endpoint applications, BMC behavior and paths outside the selected test targets',
    'ASIC forwarding, physical port speeds and performance',
    'LLDP and MLAG operational output is diagnostic evidence only',
]


def _expanded(config):
    """Match compressed VLAN keys to the expanded NVUE representation."""
    result = dict(config)
    if 'interface' in result:
        result['interface'] = {k: _expanded(v) if isinstance(v, dict) else v
                               for k, v in result['interface'].items()}
    bridge = result.get('bridge') or {}
    if bridge.get('domain'):
        domains = {}
        for domain, spec in bridge['domain'].items():
            domains[domain] = spec
            if not isinstance(spec, dict) or not isinstance(spec.get('vlan'), dict):
                continue
            vlans = {}
            for key, value in spec['vlan'].items():
                if isinstance(key, str) and ('-' in key or ',' in key):
                    vlans.update(dict.fromkeys(sorted(vlan_ids(key)), value))
                else:
                    vlans[key] = value
            domains[domain] = dict(spec, vlan=vlans)
        result['bridge'] = dict(bridge, domain=domains)
    return result


def _port_result(link, observed):
    if observed is None:
        return dict(link, state='missing', passed=False)
    state = observed.get('operstate', 'unknown')
    if link.get('local_admin_down'):
        # NO-CARRIER can leave an enabled interface operationally DOWN. Check
        # IFF_UP where available, in addition to the separate NVUE baseline.
        flags = observed.get('flags')
        if isinstance(flags, list):
            enabled = 'UP' in flags
            return dict(link, state=state, admin_state='UP' if enabled else 'DOWN',
                        passed=not enabled and state != 'UP')
        return dict(link, state=state, passed=state == 'DOWN')
    # VX can report either carrier state at the far end of a disabled link.
    return dict(link, state=state, passed=bool(link.get('admin_down')) or state == 'UP')


def _links(planned, capture):
    check = dict(check='control_links', command=capture['command'], expected=len(planned), up=0, passed_ports=0)
    if not planned:
        return dict(check, skipped=True, reason='no_control_links')
    try:
        if not capture['collected']:
            raise ValueError(capture.get('error') or 'Could not read link states')
        actual = {item['ifname']: item for item in json.loads(capture['stdout'])}
        ports = [_port_result(link, actual.get(link['interface'])) for link in planned]
        return dict(check, interfaces=ports, up=sum(port['state'] == 'UP' for port in ports),
                    passed_ports=sum(port['passed'] for port in ports),
                    passed=all(port['passed'] for port in ports))
    except Exception as error:
        return dict(check, passed=False, error=f'{type(error).__name__}: {str(error)[:512]}',
                    interfaces=[dict(link, state='unknown', passed=False) for link in planned])


def _bgp(vrf, wanted, execute):
    command = f'nv show vrf {shlex.quote(vrf)} router bgp neighbor -o json'
    check = dict(check='bgp', command=command, tenant=vrf, expected=len(wanted), up=0)
    try:
        response = execute(command, 45)
        if response['exit']:
            raise ValueError('BGP query failed')
        peers = json.loads(response['stdout'])
        if not isinstance(peers, dict):
            raise ValueError('Expected a mapping of BGP neighbors')
        rows = []
        for address in sorted(set(wanted) | set(peers)):
            observed = peers.get(address) or {}
            state = observed.get('session-state', 'missing')
            rows.append(dict(address=address, expected=address in wanted, state=state,
                             description=observed.get('description'), remote_as=observed.get('remote-as'),
                             passed=address in wanted and state == 'established'))
        return dict(check, neighbors=rows, up=sum(r['passed'] for r in rows), passed=all(r['passed'] for r in rows))
    except Exception as error:
        return dict(check, passed=False, error=f'{type(error).__name__}: {str(error)[:512]}',
                    neighbors=[dict(address=address, expected=True, state='unknown', passed=False)
                               for address in wanted])


def _diagnostic(command, execute):
    check = dict(check='control_evidence', command=command, informational=True)
    try:
        output = execute(command, 30)
        ok = output['exit'] == 0 and bool(output['stdout'].strip())
        if ok and command == CLAG_STATUS:
            # Only the per-bond Proto-Down Reason indicates an active delay.
            # 'nv show mlag' also prints the configured timer after convergence.
            check['mlag_initializing'] = any(
                re.fullmatch(r'\s*\S+\s+\S+\s+\d+\s+\S+\s+init-delay\s*', line)
                for line in output['stdout'].splitlines())
        return dict(check, passed=ok, status='collected' if ok else 'error', exit=output['exit'])
    except Exception as error:
        return dict(check, passed=False, status='error', error=type(error).__name__)


def _unicast(value):
    if not isinstance(value, str):
        raise ValueError('Expected an IPv4 address')
    ip = IPv4Address(value)
    if (str(ip) != value or ip.is_multicast or ip.is_loopback or ip.is_unspecified
            or ip.is_reserved or ip.is_link_local):
        raise ValueError('Expected a data-plane IPv4 unicast address')
    return ip


def _terminal_address(terminal, capture):
    interface = terminal.get('interface')
    address = terminal.get('address')
    check = dict(check='control_address', interface=interface, address=address,
                 vlan=terminal.get('vlan'), vrf=terminal.get('vrf'), gateway=terminal.get('gateway'),
                 command=capture['command'], actual_addresses=[], passed=False)
    try:
        if interface not in ('eth1', 'bond0'):
            raise ValueError('Unexpected test interface')
        if not isinstance(address, str) or '/' not in address:
            raise ValueError('Expected an IPv4 address with prefix length')
        src = IPv4Interface(address)
        _unicast(str(src.ip))
        if not capture['collected']:
            raise ValueError(capture.get('error') or 'Could not collect interface addresses')
        device = next((i for i in json.loads(capture['stdout']) if i['ifname'] == interface), None)
        if not device:
            raise ValueError('Missing test interface')
        observed = [f"{a['local']}/{a['prefixlen']}" for a in device.get('addr_info', [])
                    if a.get('family') == 'inet']
        check.update(actual_addresses=observed, state=device.get('operstate'))
        # Pin to one source address. Otherwise ping -I <device> could use a different source.
        if observed != [str(src)]:
            raise ValueError('Data interface IPv4 address differs from the plan')
        check['passed'] = True
        return check, src
    except (ValueError, KeyError, AttributeError, TypeError) as error:
        check['error'] = str(error)[:512]
        return check, None


def _main_routes(capture):
    """Reuse the host snapshot, keeping exact IPv4 prefixes in the main table only."""
    if not capture['collected']:
        raise ValueError(capture.get('error') or 'Could not collect the route table')
    routes = {}
    entries = json.loads(capture['stdout'])
    if not isinstance(entries, list):
        raise ValueError('Expected a list of routes')
    for row in entries:
        if row.get('table', 'main') not in ('main', 254, '254'):
            continue
        dst = row['dst']
        if row.get('family') == 'inet6' or ':' in dst or ':' in str(row.get('gateway', '')):
            continue
        # iproute2 can omit the prefix length for a host route.
        prefix = IPv4Network('0.0.0.0/0' if dst == 'default' else dst)
        routes.setdefault(prefix, []).append(row)
    return routes


def _lookup_address(prefix, connected, routes):
    """Find a usable address for this specific route without walking a large network."""
    # A connected subnet or more-specific route legitimately wins longest-prefix match.
    excluded = [net for net in routes if net.prefixlen > prefix.prefixlen]
    excluded.append(connected)
    excluded.extend(map(IPv4Network, ('0.0.0.0/8', '127.0.0.0/8', '169.254.0.0/16', '224.0.0.0/3')))
    offset = int(prefix.prefixlen < 31)
    first = int(prefix.network_address) + offset
    last = int(prefix.broadcast_address) - offset
    for other in sorted(excluded):
        if first < int(other.network_address):
            break
        first = max(first, int(other.broadcast_address) + 1)
    return str(IPv4Address(first)) if first <= last else None


def _path(row):
    return dict(gateway=row.get('gateway'), interface=row.get('dev'))


def _matches_route(row, check):
    return (row.get('type', 'unicast') == 'unicast' and row.get('dev') == check['interface']
            and row.get('gateway') == check['gateway'])


def _check_path(check, address, execute):
    if address is None:
        check['lookup_skipped'] = True
        return
    # No interface or source binding. The kernel must choose the data port on its own.
    check.update(lookup_address=address, lookup_command=f'ip -j -4 route get {address}')
    output = execute(check['lookup_command'], 10)
    if output['exit']:
        raise ValueError('IPv4 route lookup failed')
    result = json.loads(output['stdout'])
    if not isinstance(result, list) or len(result) != 1:
        raise ValueError('Expected exactly one IPv4 route lookup result')
    observed = result[0]
    check['lookup'] = _path(observed)
    check['lookup_ok'] = _matches_route(observed, check)


def _terminal_routes(terminal, src, capture, execute, checks):
    """Check installed routes and the path chosen for an unbound application."""
    default = dict(check='control_default_route', prefix='0.0.0.0/0', interface='eth0',
                   command=capture['command'], passed=False)
    checks.append(default)
    try:
        actual = _main_routes(capture)
        defaults = actual.get(IPv4Network(default['prefix']), [])
        default['paths'] = [_path(row) for row in defaults]
        if not defaults or any(row.get('dev') != 'eth0' or row.get('type', 'unicast') != 'unicast'
                               for row in defaults):
            default['error'] = 'Expected IPv4 default routing exclusively through eth0'
        else:
            default['passed'] = True
    except (ValueError, KeyError, AttributeError, TypeError) as error:
        actual = None
        default['error'] = f'{type(error).__name__}: {str(error)[:512]}'

    for removed in terminal.get('removed_routes', []):
        check = dict(check='control_route_removed', command=capture['command'], passed=False, prefix=removed)
        checks.append(check)
        try:
            if actual is None:
                raise ValueError(default['error'])
            # Only the managed data path should disappear, never a connected or management route.
            rows = actual.get(IPv4Network(removed), [])
            check['paths'] = [_path(row) for row in rows if row.get('gateway')
                              and row.get('dev') == terminal.get('interface')]
            check['passed'] = not check['paths']
            if not check['passed']:
                check['error'] = 'The previous data route is still installed'
        except (TypeError, ValueError) as error:
            check['error'] = str(error)[:512]

    planned = set()
    for route in terminal['routes']:
        check = dict(check='control_route', command=capture['command'], passed=False,
                     interface=terminal.get('interface'))
        checks.append(check)
        try:
            check.update(prefix=route['to'], gateway=route['via'])
            prefix = IPv4Network(route['to'])
            if not prefix.prefixlen or str(prefix) != route['to']:
                raise ValueError('Invalid data route prefix')
            if src is None:
                raise ValueError('Lookup withheld because the source address check failed')
            gateway = _unicast(route['via'])
            if (gateway not in src.network or gateway == src.ip or route['via'] != terminal.get('gateway')
                    or prefix.subnet_of(src.network)):
                raise ValueError('Invalid terminal route or gateway')
            planned.add(prefix)
            if actual is None:
                raise ValueError(default['error'])
            rows = actual.get(prefix, [])
            check['paths'] = [_path(row) for row in rows]
            check['table_ok'] = bool(rows) and all(_matches_route(row, check) for row in rows)
            _check_path(check, _lookup_address(prefix, src.network, actual), execute)
            check['passed'] = check['table_ok'] and (check.get('lookup_skipped') or check['lookup_ok'])
            if not check['table_ok']:
                check['error'] = 'Missing or unexpected IPv4 route in the main table'
            elif not check['passed']:
                check['error'] = 'IPv4 route lookup selected an unexpected next hop or interface'
        except Exception as error:
            check['error'] = f'{type(error).__name__}: {str(error)[:512]}'
    return planned


def _terminal_ping(name, interface, src, gateway, target, execute, planned=None):
    check = dict(check='control_ping', source=name, interface=interface, passed=False,
                 source_address=str(src.ip) if src else None, ipv4_packet_bytes=84, payload_bytes=56)
    try:
        kind = target['kind']
        check.update(scope=kind, target=target['name'], target_interface=target.get('interface'),
                     address=target['address'])
        if src is None:
            raise ValueError('Probe withheld because the source address check failed')
        dst = _unicast(target['address'])
        if dst == src.ip or (src.network.prefixlen < 31 and
                             dst in (src.network.network_address, src.network.broadcast_address)):
            raise ValueError('Invalid test destination')
        if kind == 'routed':
            if dst in src.network or _unicast(gateway) not in src.network:
                raise ValueError('Invalid gateway or routed destination')
            if planned is not None and not any(dst in prefix for prefix in planned):
                return dict(check, skipped=True, reason='no_control_route')
        elif (kind not in ('gateway', 'peer') or dst not in src.network
              or (kind == 'gateway' and str(dst) != gateway)):
            raise ValueError('Invalid on-link destination')
        # Only the verified data interface and parsed unicast IP enter the command.
        # Resolve ARP and let the fabric learn the endpoint before the scored probe.
        # Keep both commands in the check log, without counting the warm-up packet.
        warmup = f'ping -n -4 -I {interface} -c 1 -W 1 -w 2 {dst}'
        check['warmup_command'] = warmup
        try:
            check['warmup_exit'] = execute(warmup, 5)['exit']
        except Exception as error:
            check['warmup_error'] = type(error).__name__
        command = f'ping -n -4 -I {interface} -c 3 -i 0.5 -W 1 -w 4 -s 56 {dst}'
        check['command'] = command
        response = execute(command, 10)
        check['exit'] = response['exit']
        output = response['stdout']
        stats = re.search(r'(\d+) packets transmitted,\s*(\d+)(?: packets)? received,.*?([\d.]+)% packet loss', output)
        if not stats:
            raise ValueError('Ping packet summary unavailable')
        tx, rx, loss = int(stats[1]), int(stats[2]), float(stats[3])
        rtt = re.search(r'(?:rtt|round-trip).*?=\s*[\d.]+/([\d.]+)/', output)
        check.update(transmitted=tx, received=rx, loss_percent=loss,
                     rtt_avg_ms=float(rtt[1]) if rtt else None,
                     passed=response['exit'] == 0 and tx == rx == 3 and loss == 0)
    except Exception as error:
        check['error'] = f'{type(error).__name__}: {str(error)[:512]}'
    return check


def inspect_control(expected, execute, result):
    """Run IP probes only for explicit test terminals, never for passive external endpoints."""
    switch = expected['role'] == 'switch'
    captures = (SWITCH_SNAPSHOTS + (('addresses.json', 'ip -j address show'),) if switch else
                [item for item in HOST_SNAPSHOTS if item[0] != 'spx-sysctl.conf'])
    applied = capture_configurations(captures, execute, result)
    snapshots = {item['name']: item for item in result['config_snapshots']}
    checks = result['checks']
    links = expected.get('links', [])
    link_check = _links(links, snapshots['addresses.json'])
    checks.append(link_check)
    if not switch:
        if 'terminal' in expected:
            terminal = expected['terminal']
            address_check, src = _terminal_address(terminal, snapshots['addresses.json'])
            checks.append(address_check)
            planned_routes = None
            if 'routes' in terminal:  # Historical plans did not persist terminal routes.
                planned_routes = _terminal_routes(terminal, src, snapshots['routes.json'], execute, checks)
            targets = terminal.get('targets', [])
            if not targets:
                checks.append(dict(check='control_ping', skipped=True, reason='no_control_targets'))
            for target in targets:
                checks.append(_terminal_ping(result['node'], address_check['interface'], src,
                                             terminal.get('gateway'), target, execute, planned_routes))
        return
    planned = expected.get('verification_config')
    config = dict(check='applied_config', passed=False, command=snapshots['nvue.yaml']['command'])
    checks.append(config)
    if not planned:
        config['error'] = 'Missing Control configuration baseline'
        return
    if not isinstance(applied, dict):
        config['error'] = snapshots['nvue.yaml'].get('error') or 'No valid NVUE configuration was collected'
    else:
        try:
            mismatches = differences(_expanded(planned), _expanded(applied))
            config.update(mismatches=mismatches, passed=not mismatches)
        except (AttributeError, TypeError, ValueError) as error:
            config['error'] = f'{type(error).__name__}: {str(error)[:512]}'
    for vrf, settings in planned.get('vrf', {}).items():
        bgp = (settings or {}).get('router', {}).get('bgp', {})
        if bgp.get('neighbor') and bgp.get('state') != 'disabled':
            checks.append(_bgp(str(vrf), bgp['neighbor'], execute))
    if any(link['peer_role'] == 'switch' for link in links):
        checks.append(_diagnostic('sudo -n /usr/sbin/lldpctl -f json', execute))
    if planned.get('mlag'):
        checks.append(_diagnostic('nv show mlag', execute))
        if planned['mlag'].get('state') == 'enabled' and any(
                not port['passed'] and port['state'] == 'DOWN' for port in link_check.get('interfaces', [])):
            checks.append(_diagnostic(CLAG_STATUS, execute))
