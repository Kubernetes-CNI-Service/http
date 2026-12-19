"""Adapt the generated Control NVUE document, never the site's source inventory."""
from collections import defaultdict
from ipaddress import ip_address, ip_interface
from pathlib import Path
import re

import yaml

from .web_identity import AccessError


# The source includes production accounts, management servers, ACLs and hardware
# settings. Build a fresh document and opt in to data-plane namespaces only.
_INTERFACE = ('type', 'description', 'vrf', 'ipv4', 'ipv6', 'bridge', 'bond',
              'vlan', 'base-interface', 'evpn', 'link')
_EXCLUDED = {'aaa', 'password', 'hashed-password', 'authentication', 'secret', 'key-chain',
             'snmp', 'radius', 'tacacs', 'snippet', 'snippets', 'acl', 'telemetry', 'qos',
             'adaptive-routing', 'offload', 'offload-mode'}


def _clean(value):
    if isinstance(value, dict):
        return {k: _clean(v) for k, v in value.items() if k not in _EXCLUDED and v is not None}
    if isinstance(value, list):
        return [_clean(v) for v in value]
    return value


def _keep(data, fields):
    return {k: data[k] for k in fields if data.get(k) is not None}


def _interfaces(original, mapping):
    refs = {'lo': 'lo', **mapping}
    interfaces = {'eth0': {'type': 'eth', 'vrf': 'mgmt', 'ipv4': {'dhcp-client': {'state': 'enabled'}}}}
    for port, target in mapping.items():
        # A bond member may not have a separate physical interface stanza.
        raw = original.get(port, {})
        if raw.get('vrf') == 'mgmt':
            refs.pop(port)
            raw = {}
        interfaces[target] = dict(_keep(raw, _INTERFACE), type='swp')

    for name, raw in original.items():
        if name == 'eth0' or raw.get('vrf') == 'mgmt':
            continue
        kind = raw.get('type')
        if kind in ('bond', 'peerlink'):
            members = {mapping[port]: {} for port in raw['bond']['member'] if port in mapping and port in refs}
            if not members:
                continue
            raw = dict(raw, bond=dict(raw['bond'], member=members))
        elif kind not in ('svi', 'loopback') and name != 'lo':
            continue
        refs[name] = name
        interfaces[name] = _keep(raw, _INTERFACE)

    for name, raw in original.items():
        if raw.get('type') != 'sub' or raw.get('vrf') == 'mgmt':
            continue
        base = raw['base-interface']
        if base not in refs:
            continue
        target = refs[base] + '.' + name.rsplit('.', 1)[-1]
        refs[name] = target
        interfaces[target] = _keep(raw, _INTERFACE)
        interfaces[target]['base-interface'] = refs[base]

    for raw in interfaces.values():
        if 'link' in raw:
            link = _keep(raw.pop('link'), ('state', 'mtu', 'mac-address'))
            if link:
                raw['link'] = link
    return interfaces, refs


def _ip(value):
    try:
        return ip_address(str(value))
    except ValueError:
        return None


def _routing(router, refs):
    bgp = router.get('bgp', {})
    groups = bgp.get('peer-group', {})
    dropped = set()
    for name, group in list(groups.items()):
        source = group.get('update-source')
        if source and not _ip(source):
            if source in refs:
                group['update-source'] = refs[source]
            else:
                dropped.add(name)
                del groups[name]
    if not groups:
        bgp.pop('peer-group', None)
    neighbors = {}
    for peer, spec in bgp.pop('neighbor', {}).items():
        if spec.get('peer-group') in dropped:
            continue
        if _ip(peer):
            neighbors[peer] = spec
        elif peer in refs:
            neighbors[refs[peer]] = spec
    if neighbors:
        bgp['neighbor'] = neighbors

    routes = router.get('static', {})
    for prefix, spec in list(routes.items()):
        via = {}
        for hop, settings in spec.get('via', {}).items():
            if settings.get('type') == 'interface':
                if hop not in refs:
                    continue
                hop = refs[hop]
            via[hop] = settings
        if via:
            spec['via'] = via
        else:
            del routes[prefix]
    if not routes:
        router.pop('static', None)


def _policy(router, refs):
    for route_map in router.get('policy', {}).get('route-map', {}).values():
        rules = route_map.get('rule', {})
        for sequence, rule in list(rules.items()):
            match = rule.get('match', {})
            if 'interface' in match:
                if match['interface'] in refs:
                    match['interface'] = refs[match['interface']]
                else:
                    # Retain the map and its implicit deny, never widen a permit.
                    del rules[sequence]
        if not rules:
            route_map['rule'] = {'10': {'action': {'deny': {}}}}


def read_switch(source: Path, name: str):
    """Parse once so the AIR port plan and guest config use the same frozen document."""
    if source.is_symlink() or not source.is_file():
        raise AccessError(400, 'Control AIR 交换机或端口映射无效。')
    try:
        document = yaml.load(source.read_text(encoding='utf-8'), Loader=getattr(yaml, 'CSafeLoader', yaml.SafeLoader))
        if not isinstance(document, list) or len(document) != 1 or set(document[0]) != {'set'}:
            raise ValueError
        original = document[0]['set']
        hostname = original.get('system', {}).get('hostname')
        if not original or (hostname and hostname != name):
            raise ValueError
        for port, raw in original.get('interface', {}).items():
            if not isinstance(port, str) or not isinstance(raw.get('link', {}), dict):
                raise ValueError
        return original
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError, yaml.YAMLError):
        raise AccessError(400, f'{name} 的 Control NVUE 配置无法转换为 AIR 配置。') from None


def adapt_switch(original, name: str, mapping: dict[str, str]):
    """Accept a flat swpN destination or preserve the exact native lane."""
    if (any(not isinstance(p, str) or not isinstance(q, str)
            or not re.fullmatch(r'swp[1-9][0-9]*(?:s[0-3])?', p)
            or (p != q and not re.fullmatch(r'swp[1-9][0-9]*', q))
            for p, q in mapping.items()) or len(set(mapping.values())) != len(mapping)):
        raise AccessError(400, 'Control AIR 交换机或端口映射无效。')
    warnings = []
    try:
        cfg = _clean(_keep(original, ('bridge', 'router', 'evpn', 'nve')))
        cfg['system'] = {'hostname': name, 'ssh-server': {'state': 'enabled'}}
        interfaces, refs = _interfaces(original.get('interface', {}), mapping)
        cfg['interface'] = _clean(interfaces)
        if original.get('mlag') and 'peerlink' in interfaces:
            cfg['mlag'] = _clean(_keep(original['mlag'], ('state', 'mac-address', 'peer-ip', 'priority', 'init-delay')))
            anycast = original.get('system', {}).get('global', {}).get('anycast-mac')
            if isinstance(anycast, str) and anycast:
                cfg['system']['global'] = {'anycast-mac': anycast}
        else:
            if original.get('mlag'):
                warnings.append(f'{name}: MLAG peerlink 未接入仿真，保留单机 VLAN 与普通 Bond。')
            for iface in cfg['interface'].values():
                iface.get('bond', {}).pop('mlag', None)
            cfg.get('nve', {}).get('vxlan', {}).pop('mlag', None)

        if 'router' in cfg:
            cfg['router'] = _keep(cfg['router'], ('bgp', 'bfd', 'vrr', 'policy'))
            _policy(cfg['router'], refs)
            if not cfg['router']:
                del cfg['router']
        for vrf, data in original.get('vrf', {}).items():
            if vrf == 'mgmt':
                continue
            entry = _clean(_keep(data, ('evpn', 'loopback', 'router')))
            if 'router' in entry:
                entry['router'] = _keep(entry['router'], ('bgp', 'static'))
                _routing(entry['router'], refs)
                if not entry['router']:
                    del entry['router']
            cfg.setdefault('vrf', {})[vrf] = entry
        return cfg, warnings
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError, yaml.YAMLError):
        raise AccessError(400, f'{name} 的 Control NVUE 配置无法转换为 AIR 配置。') from None


def _external_interfaces(interfaces, external_ports):
    """An Ubuntu endpoint can provide carrier, but never a BGP session."""
    external = set(external_ports)
    for name, iface in interfaces.items():
        members = iface.get('bond', {}).get('member', {})
        if members and external.issuperset(members):
            external.add(name)
    external.update(name for name, iface in interfaces.items() if iface.get('base-interface') in external)
    return external


def prune_peers(configs: dict[str, dict], links=()):
    """Retain numbered peers on other lab switches and exclude external unnumbered links."""
    external = defaultdict(set)
    for a, b in links:
        if a['node'] not in configs:
            external[b['node']].add(b['interface'])
        if b['node'] not in configs:
            external[a['node']].add(a['interface'])
    owners = defaultdict(set)
    for name, cfg in configs.items():
        for iface in [*cfg['interface'].values(), *(v.get('loopback', {}) for v in cfg.get('vrf', {}).values())]:
            for family in ('ip', 'ipv4', 'ipv6'):
                for address in iface.get(family, {}).get('address', {}):
                    try:
                        owners[ip_interface(str(address)).ip].add(name)
                    except ValueError:
                        raise AccessError(400, f'{name} 的 Control AIR 接口地址无效。') from None
    warnings = []
    for name, cfg in configs.items():
        excluded = _external_interfaces(cfg['interface'], external[name])
        count = 0
        for vrf in cfg.get('vrf', {}).values():
            bgp = vrf.get('router', {}).get('bgp', {})
            peers = bgp.get('neighbor', {})
            for address in list(peers):
                ip = _ip(address)
                if address in excluded or (ip and not owners[ip] - {name}):
                    del peers[address]
                    count += 1
            if not peers:
                bgp.pop('neighbor', None)
        if count:
            warnings.append(f'{name}: 已移除 {count} 个仿真范围外的 BGP 邻居。')
    return warnings
