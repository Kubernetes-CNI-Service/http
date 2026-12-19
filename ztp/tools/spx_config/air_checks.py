"""Read-only RA evidence and applied-configuration checks for Cumulus VX.

Hardware QoS/AR/telemetry and DOCA are deliberately outside the AIR pass criteria.
Command success for diagnostic evidence is never reported as configuration compliance.
"""
import json
import shlex
import ipaddress
import re

import yaml

from .target import RA_24


SWITCH_SNAPSHOTS = (
    ('nvue.yaml', 'nv config show --expand'),
    ('nv-set.txt', 'nv config show -o commands'),
    ('frr-running.conf', "sudo -n vtysh -c 'show running-config'"),
    ('interfaces.conf', 'cat /etc/network/interfaces'),
)
HOST_SNAPSHOTS = (
    ('netplan.yaml', 'sudo -n netplan get'),
    ('addresses.json', 'ip -j address show'),
    ('routes.json', 'ip -j route show table all'),
    ('spx-sysctl.conf', 'cat /etc/sysctl.d/90-spx-air.conf'),
)


def applied_document(text):
    document = yaml.safe_load(text)
    if isinstance(document, list):
        parts = [item['set'] for item in document if isinstance(item, dict) and 'set' in item]
        if len(parts) != 1 or not isinstance(parts[0], dict):
            raise ValueError('Expected one NVUE set document')
        return parts[0]
    if isinstance(document, dict):
        return document.get('set', document)
    raise ValueError('Invalid NVUE configuration document')


def differences(wanted, actual, path=''):
    """Compare explicit planned values, allowing additional NVUE defaults."""
    # NVUE renders this enum as a keyed collection, even when set as a scalar.
    # Limit compatibility to the neighbor-state schema; arbitrary maps stay strict.
    if (isinstance(wanted,str) and wanted in ('delay','failed','incomplete','noarp','permanent','probe','reachable','stale')
            and re.fullmatch(r'/interface/[^/]+/neighbor/ipv[46]/[^/]+/lladdr/(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}/state',path)
            and actual in ({wanted:{}},{wanted:None})):
        return []
    if isinstance(wanted, dict):
        observed = {str(k):v for k,v in actual.items()} if isinstance(actual, dict) else {}
        if path == '/router/bfd' and isinstance(actual, dict) and observed.get('offload') in (None, 'disabled'):
            observed.setdefault('offload-mode', 'control-plane')
        return [difference for key,value in wanted.items() for difference in (
                differences(value, observed[str(key)], path+'/'+str(key)) if str(key) in observed else
                [dict(path=path+'/'+str(key),expected=value,actual='[missing]')])]
    if isinstance(wanted, list):
        same = wanted == actual
    elif wanted is None:
        same = actual in (None,{})  # NVUE empty-key collections may render as {}.
    else:
        same = str(wanted) == str(actual)
    return [] if same else [dict(path=path, expected=wanted, actual=actual)]


def loopback_scope(expected, topology):
    """Same-AS Spines have no required path through Leaves back into their own AS."""
    wanted=set(expected.get('plane_loopbacks',[]))
    excluded=[]
    if expected['role']=='spine' and expected.get('asn') is not None:
        sessions=set(expected.get('peers',[]))|set(expected.get('overlay_peers',[]))
        for name,peer in (topology or {}).items():
            prefix=peer.get('loopback')
            if (peer.get('role')=='spine' and str(peer.get('asn'))==str(expected['asn'])
                    and prefix in wanted and prefix!=expected.get('loopback')
                    and prefix.split('/')[0] not in sessions):
                wanted.remove(prefix)
                excluded.append(dict(node=name,loopback=prefix,asn=peer['asn']))
    return sorted(wanted),excluded


def capture_configurations(captures, execute, result):
    """Capture each file independently and return the parsed, applied NVUE document."""
    snapshots = result['config_snapshots'] = []
    applied = None
    for filename,command in captures:
        entry = dict(name=filename, command=command)
        snapshots.append(entry)
        try:
            output = execute(command, 45)
            entry.update(output, collected=output['exit']==0 and bool(output['stdout'].strip()))
            if filename == 'nvue.yaml' and entry['collected']:
                applied = applied_document(output['stdout'])
        except Exception as error:
            entry.update(collected=False, error=type(error).__name__+': '+str(error)[:512])
    result['config_capture'] = dict(total=len(snapshots), collected=sum(c['collected'] for c in snapshots))
    return applied


def inspect_node(expected, execute, result, topology=None):
    """Run even after an earlier BGP/JSON failure; preserve each capture independently."""
    switch = expected['role'] != 'host'
    captures = list(SWITCH_SNAPSHOTS if switch else HOST_SNAPSHOTS)
    if expected.get('bonds'):
        captures.extend([
            ('bond-links.json','ip -j -d link show'),
            ('bond-status.txt',"sudo -n sh -c 'cat /proc/net/bonding/bond*'"),
            ('networkd-dropins.conf',"sudo -n sh -c 'cat /etc/systemd/network/10-netplan-bond*.netdev.d/90-spx-air.conf /etc/systemd/network/10-netplan-bond*.network.d/90-spx-air.conf'"),
        ])
    if expected.get('static_neighbors'):
        captures.append(('static-neighbors.json','ip -j -4 neigh show'))
    applied = capture_configurations(captures, execute, result)
    if not switch:
        return
    ra24 = expected.get('ra_version') == RA_24
    source_reference = 'RA 2.4 / Cumulus 5.19.0' if ra24 else None
    planned = expected.get('verification_config')
    if planned:
        groups = [('loopback_config', {'interface':{'lo':planned['interface']['lo']}}),
                  ('routing_config', {'router':planned['router'], 'vrf':planned['vrf']}),
                  ('interface_config', {'interface':{k:v for k,v in planned['interface'].items() if k!='lo'}})]
        for key,section in (('vtep_config','nve'),('evpn_config','evpn'),('lldp_config','system')):
            if section in planned:
                groups.append((key,{section:planned[section]}))
        for check,wanted in groups:
            mismatch = differences(wanted,applied or {})
            result['checks'].append(dict(check=check, passed=applied is not None and not mismatch,
                mismatches=mismatch, reference=source_reference or 'RA 4.1.2 / 4.2.4 / 4.3 / 4.4'))
        try:
            output = execute('ip -j address show', 30)
            if output['exit']:
                raise ValueError('Interface query failed')
            interfaces = {i['ifname']:i for i in json.loads(output['stdout'])}
            ports = []
            for port,config in planned['interface'].items():
                actual = interfaces.get(port,{})
                addresses = {str(a.get('local'))+'/'+str(a.get('prefixlen')) for a in actual.get('addr_info',[])}
                wanted_addresses = set(config.get('ipv4',{}).get('address',{}))
                link = config.get('link',{})
                address_ok = wanted_addresses <= addresses
                mtu_ok = 'mtu' not in link or str(actual.get('mtu'))==str(link['mtu'])
                mac_ok = 'mac-address' not in link or actual.get('address','').lower()==link['mac-address'].lower()
                up = actual.get('operstate')=='UP' or port=='lo' and 'UP' in actual.get('flags',[])
                ports.append(dict(interface=port, addresses=sorted(addresses), expected_addresses=sorted(wanted_addresses),
                    state=actual.get('operstate','missing'), mtu=actual.get('mtu'), mac=actual.get('address'),
                    address_ok=address_ok,mtu_ok=mtu_ok,mac_ok=mac_ok,passed=address_ok and mtu_ok and mac_ok and up))
            result['checks'].append(dict(check='switch_interfaces',passed=bool(ports) and all(p['passed'] for p in ports),
                interfaces=ports,reference=source_reference or 'RA 4.1.2 p26'))
        except Exception as error:
            result['checks'].append(dict(check='switch_interfaces',passed=False,error=type(error).__name__+': '+str(error)[:512]))
        try:
            from .air_routes import inspect_underlay
            inspect_underlay(expected, topology, *loopback_scope(expected, topology), execute, result,
                             source_reference or 'RA 7.2.1.4 p142-143')
        except Exception as error:
            result['checks'].append(dict(check='loopback_routes',passed=False,error=type(error).__name__+': '+str(error)[:512]))
    else:
        result['checks'].append(dict(check='applied_config',skipped=True,reason='legacy_plan_no_config_baseline'))
    pure_l3 = expected.get('network_mode') == 'pure_l3'
    if pure_l3:
        from .air_l3_checks import inspect_host_routes
        inspect_host_routes(expected, execute, result)
    # These are operational evidence, not pass criteria: an empty table can be healthy.
    commands = [
        ('RA 4.1.2 p26', 'nv show interface'),
        ('RA 4.4 p55', 'nv show router bgp'),
        ('RA 4.4 p55', 'nv show vrf default router bgp address-family ipv4-unicast route brief'),
        ('RA 4.4 p55', 'nv show vrf default router rib ipv4 route brief'),
        ('RA 7.1.4 p132', 'nv show maintenance'),
    ]
    if switch and expected['role']=='leaf':
        commands.extend([
            ('RA 4.4 p55', 'nv show system lldp unreachable-prefix'),
            ('RA 4.4 p55', "sudo -n vtysh -c 'show zebra lldp stats'"),
            ('RA 4.4 p55', "sudo -n vtysh -c 'show zebra lldp downlink detail'"),
        ])
        if not pure_l3:
            commands.append(('RA 4.3 p41', 'nv show nve'))
        for tenant in (planned or {}).get('vrf',{}):
            if tenant in ('default','mgmt'):
                continue
            prefix = 'nv show vrf '+shlex.quote(tenant)
            commands.extend([
                ('RA 4.3 p50', prefix+' evpn'),
                ('RA 4.3 p50', prefix+' evpn bgp-info'),
                ('RA 4.3 p50', prefix+' evpn nexthop-vtep'),
                ('RA 4.3 p50', prefix+' router bgp address-family ipv4-unicast route brief'),
                ('RA 4.4 p55 (Tenant VRF)', prefix+' router bgp address-family ipv4-unreachability route'),
                ('RA 4.4 p55 (Tenant VRF)', prefix+' router rib unreachable-prefixes'),
            ])
    if pure_l3:
        commands.append(('RA 4.4.3 p53',
                         'nv show vrf default router bgp address-family ipv4-unicast soo-route'))
        default_bgp = (planned or {}).get('vrf', {}).get('default', {}).get('router', {}).get('bgp', {})
        if default_bgp.get('address-family', {}).get('ipv4-unreachability', {}).get('state') == 'enabled':
            commands.extend([
                ('RA 4.4.4.1 p54', 'nv show vrf default router bgp address-family ipv4-unreachability route'),
                ('RA 4.4.4.1 p54', 'nv show vrf default router rib unreachable-prefixes'),
            ])
    if ra24:
        commands.extend([(None, 'nv show router bfd'), (None, 'cat /etc/os-release')])
    for reference,command in commands:
        reference = source_reference or reference
        try:
            output = execute(command, 30)
            result['checks'].append(dict(check='ra_evidence',command=command,reference=reference,
                informational=True,passed=output['exit']==0,status='collected' if output['exit']==0 else 'error',exit=output['exit']))
        except Exception as error:
            result['checks'].append(dict(check='ra_evidence',command=command,reference=reference,
                informational=True,passed=False,status='error',error=type(error).__name__))
