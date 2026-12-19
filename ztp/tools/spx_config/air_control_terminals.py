"""Choose untagged test endpoints on existing Control links inside the AIR lab."""
from collections import defaultdict
from ipaddress import IPv4Interface, IPv4Network

from .web_identity import AccessError


def shutdown(interface):
    state = interface.get('link', {}).get('state')
    return state == 'down' or isinstance(state, dict) and 'down' in state


def _terminal_vlan(interface):
    """Resolve the VLAN for untagged traffic without interpreting a trunk's allow list."""
    if shutdown(interface) or interface.get('vrf') == 'mgmt':
        return None
    domains = interface.get('bridge', {}).get('domain', {})
    if len(domains) != 1:
        return None
    domain = next(iter(domains.values()))
    if not isinstance(domain, dict) or ('access' in domain) == ('untagged' in domain):
        return None
    native = 'untagged' in domain
    value = str(domain['untagged' if native else 'access'])
    if value.isdecimal() and 1 <= int(value) <= 4094:
        return int(value), native
    return None


def _ipv4(values):
    for value in values:
        try:
            yield IPv4Interface(str(value))
        except ValueError:
            continue


def _addresses(node, cfg, gateways, reserved):
    for iface in cfg.get('interface', {}).values():
        ipv4 = iface.get('ipv4', {})
        vrr = ipv4.get('vrr', {})
        addresses = list(_ipv4(ipv4.get('address', {})))
        virtual = list(_ipv4(vrr.get('address', {})))
        reserved.update(a.ip for a in addresses + virtual)
        if iface.get('type') != 'svi' or not iface.get('vlan') or shutdown(iface):
            continue
        vid = int(iface['vlan'])
        vrf = iface.get('vrf', 'default')
        if vrf == 'mgmt':
            continue
        # Many switches may own the same VRR virtual IP. Each real SVI address
        # is still reserved, including the ones on switches outside this lab.
        use_virtual = virtual and vrr.get('state') != 'disabled'
        for address in (virtual if use_virtual else addresses):
            gateways[vid].append((node, vrf, address))
    for vrf in cfg.get('vrf', {}).values():
        bgp = vrf.get('router', {}).get('bgp', {})
        reserved.update(a.ip for a in _ipv4(bgp.get('neighbor', {})))


def _terminal_members(node, cfg, ports):
    interfaces = cfg.get('interface', {})
    for name, iface in interfaces.items():
        resolved = _terminal_vlan(iface)
        if resolved is None:
            continue
        vlan, native = resolved
        if iface.get('type') == 'swp':
            ports[node, name] = (vlan, None, native)
        elif iface.get('type') == 'bond':
            bond = iface.get('bond', {})
            if bond.get('mode') != 'lacp':
                continue
            # Only aggregate members of the same local bond or a declared
            # multi-chassis segment. Two unrelated NICs on one VLAN stay separate.
            segment = iface.get('evpn', {}).get('multihoming', {}).get('segment', {})
            mlag = bond.get('mlag', {})
            identity = ('local', node, name)
            if segment.get('local-id') and segment.get('state') == 'enabled':
                identity = ('evpn', segment.get('mac-address'), segment['local-id'])
            elif mlag.get('id') and mlag.get('state') == 'enabled':
                identity = ('mlag', cfg.get('mlag', {}).get('mac-address'), mlag['id'])
            for port in bond.get('member', {}):
                member = interfaces.get(port, {})
                if member.get('vrf') != 'mgmt' and not shutdown(member):
                    ports[node, port] = (vlan, identity, native)


def _gateway(candidates, leaves, adjacent):
    """Prefer an edge SVI, then a directly attached gateway pair."""
    local = [c for c in candidates if c[0] in leaves]
    nearby = [c for c in candidates if c[0] in adjacent]
    choices = local or nearby or candidates
    if len({(vrf, address.network) for _, vrf, address in choices}) != 1:
        return None
    _, vrf, address = choices[0]
    if address.network.prefixlen > 30 or address.ip in (address.network.network_address, address.network.broadcast_address):
        return None
    # No route is inferred through an unselected, remote SVI.
    nodes = {n for n, _, a in (local or nearby) if a == address}
    return vrf, address.network, str(address.ip) if nodes else '', nodes


def terminal_inventory(catalog, cables, originals):
    """Return safe UI candidates and IP exclusions. Never serialize the source configurations."""
    ports, gateways, reserved = {}, defaultdict(list), set()
    groups = {s['hostname']: s.get('group') for s in catalog['switches']}
    for node, cfg in originals.items():
        _terminal_members(node, cfg, ports)
        _addresses(node, cfg, gateways, reserved)

    adjacent, connections, trunks = defaultdict(set), defaultdict(list), defaultdict(list)
    for row, (a, b) in cables:
        if a.name in originals and b.name in originals:
            adjacent[a.name].add(b.name)
            adjacent[b.name].add(a.name)
            continue
        switch, host = (a, b) if a.name in originals else (b, a)
        link = ports.get((switch.name, switch.port))
        if link is None:
            continue
        vlan, bond, native = link
        key = (host.name, vlan, bond, None if bond else row)
        group = trunks if native else connections
        group[key].append(dict(node=switch.name, port=switch.port, row=row))

    # Keep existing Access keys, names, IPs and fallback pools stable even when
    # the workbook lists native trunks first. Merge members of the same segment.
    for key, members in trunks.items():
        connections[key].extend(members)

    # L2-only VLANs receive an isolated test /24, never an invented gateway.
    pools = IPv4Network('198.18.0.0/15').subnets(new_prefix=24)
    used = {ip.network for candidates in gateways.values() for _, _, ip in candidates}
    vlan_pools, counters, available = {}, defaultdict(int), {}
    allocated = set(reserved)
    names = {n.lower() for n in [*originals, *(h['hostname'] for h in catalog['hosts'])]}
    candidates = []
    for key, members in connections.items():
        source, vlan, bond, _ = key
        leaves = {m['node'] for m in members}
        neighbors = set().union(*(adjacent[n] for n in leaves))
        if gateways[vlan]:
            info = _gateway(gateways[vlan], leaves, neighbors)
            if not info:
                continue
            vrf, network, gateway, routers = info
        else:
            if vlan not in vlan_pools:
                vlan_pools[vlan] = next((net for net in pools if not any(net.overlaps(u) for u in used)), None)
            network = vlan_pools[vlan]
            if not network:
                continue
            vrf, gateway, routers = '', '', set()

        if network not in available:
            available[network] = network.hosts()
        address = next((ip for ip in available[network] if ip not in allocated), None)
        if not address:
            continue
        allocated.add(address)
        while True:
            counters[vlan] += 1
            hostname = f'test-v{vlan}-{counters[vlan]:03d}'
            if hostname.lower() not in names:
                break
        keys = leaves | routers
        # Include shared upstream switches for EVPN access leaves, using the
        # actual cables instead of guessing connectivity from device names.
        if any(originals[n].get('evpn') for n in leaves):
            common = set.intersection(*(adjacent[n] for n in leaves))
            keys.update(sorted(n for n in common if groups[n] == 'ns_spine')[:2])
        terminal = dict(key=f'access:{members[0]["row"]}', hostname=hostname, role='host',
            source_host=source, switch_keys=['switch:' + n for n in sorted(keys)], attachments=members,
            vlan=vlan, vrf=vrf, address=f'{address}/{network.prefixlen}', gateway=gateway,
            interface='bond0' if bond else 'eth1')
        if key in trunks:
            terminal['native_vlan'] = True
            # Guest eth1, eth2, ... follow cable row order even on mixed bonds.
            terminal['attachments'] = sorted(members, key=lambda m: m['row'])
        if bond:
            terminal['nic_model'] = 'e1000'
        candidates.append(terminal)
    return candidates, reserved


def select_terminals(requests, candidates, reserved, hosts):
    by_key = {t['key']: t for t in candidates}
    selected, used = {}, set(reserved)
    for item in requests:
        if (not isinstance(item, dict) or set(item) - {'key', 'address'}
                or not isinstance(item.get('key'), str) or item['key'] not in by_key):
            raise AccessError(400, '请选择当前站点版本提供的测试接入端口。')
        candidate = by_key[item['key']]
        name = candidate['hostname']
        if name in selected or 'host:' + candidate['source_host'] in hosts:
            raise AccessError(400, '测试终端与已选设备重复占用接线，请移除冲突的设备。')
        proposed = item.get('address', candidate['address'])
        try:
            if not isinstance(proposed, str) or '/' not in proposed:
                raise ValueError
            address = IPv4Interface(proposed)
            network = IPv4Interface(candidate['address']).network
            if (address.network != network or address.ip in (network.network_address, network.broadcast_address)
                    or address.ip.is_multicast or address.ip.is_unspecified or address.ip.is_loopback
                    or address.ip.is_link_local or address.ip.is_reserved):
                raise ValueError
        except ValueError:
            raise AccessError(400, f'{name} 的 IPv4 地址和掩码必须匹配测试 VLAN 的可用子网。') from None
        if address.ip in used:
            raise AccessError(400, f'{name} 的 IP 已被交换机、网关、邻居或其他测试终端占用。')
        used.add(address.ip)
        selected[name] = dict(candidate, address=str(address), targets=[],
                              attachments=[dict(port) for port in candidate['attachments']])
    for name, terminal in selected.items():
        gateway, targets = terminal['gateway'], terminal['targets']
        if gateway:
            targets.append(dict(kind='gateway', name=f"VLAN {terminal['vlan']}", address=gateway, interface='SVI'))
        subnet = IPv4Interface(terminal['address']).network
        for peer, other in selected.items():
            if name == peer or terminal['vrf'] != other['vrf']:
                continue
            dst = IPv4Interface(other['address'])
            if terminal['vlan'] == other['vlan'] and subnet == dst.network:
                kind = 'peer'
            elif (terminal['vlan'] != other['vlan'] and gateway and other['gateway']
                  and not subnet.overlaps(dst.network)):
                kind = 'routed'
            else:
                continue
            targets.append(dict(kind=kind, name=peer, address=str(dst.ip), interface=other['interface']))
    return selected
