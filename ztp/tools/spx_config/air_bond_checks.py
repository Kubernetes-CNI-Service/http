"""Read-only checks for AIR's hardware-addressed multi-Plane experiment."""
def bond_checks(expected, links, addresses):
    by_name = {p['ifname']:p for p in links}
    by_address = {p['ifname']:p for p in addresses}
    checks = []
    for bond in expected.get('bonds', []):
        name = bond['interface']
        actual = by_name.get(name, {})
        info = actual.get('linkinfo', {})
        settings = info.get('info_data', {})
        members = []
        for member in bond['members']:
            port = by_name.get(member['interface'], {})
            no_address = not by_address.get(member['interface'], {}).get('addr_info')
            good = (port.get('master') == name and port.get('mtu') == bond['mtu']
                and port.get('address', '').lower() == bond['mac'] and 'LOWER_UP' in port.get('flags', [])
                and no_address)
            members.append(dict(member, master=port.get('master'), mac=port.get('address'),
                mtu=port.get('mtu'), state=port.get('operstate', 'missing'), no_ipv4_address=no_address, passed=good))
        wanted_members = {m['interface'] for m in bond['members']}
        observed_members = {n for n,p in by_name.items() if p.get('master') == name}
        good = (info.get('info_kind') == 'bond' and settings.get('mode') == bond['mode']
            and settings.get('packets_per_slave') == bond['packets_per_slave']
            and settings.get('miimon') == bond['miimon'] and actual.get('mtu') == bond['mtu']
            and actual.get('address', '').lower() == bond['mac'] and 'LOWER_UP' in actual.get('flags', [])
            and wanted_members == observed_members and all(m['passed'] for m in members))
        checks.append(dict(check='host_bond', interface=name, rail_id=bond['rail_id'],
            mode=settings.get('mode'), packets_per_slave=settings.get('packets_per_slave'),
            miimon=settings.get('miimon'), mac=actual.get('address'), expected_mac=bond['mac'],
            mtu=actual.get('mtu'), members=members, unexpected_members=sorted(observed_members-wanted_members), passed=good))
    return checks


def neighbor_check(expected, observed):
    neighbors = []
    for entry in expected['static_neighbors']:
        matches = [p for p in observed if p.get('dst') == entry['address'] and p.get('dev') == entry['interface']]
        good = len(matches) == 1 and matches[0].get('lladdr', '').lower() == entry['lladdr']
        state = matches[0].get('state', []) if matches else []
        if isinstance(state, str):
            state = [state]
        neighbors.append(dict(entry, observed_mac=matches[0].get('lladdr') if matches else None,
            state=state, passed=bool(good and 'PERMANENT' in state)))
    return dict(check='static_neighbors', neighbors=neighbors, passed=all(p['passed'] for p in neighbors))


def counter_observation(expected, before, after):
    """Counters include background traffic: evidence only, never a forwarding verdict."""
    rows = []
    def counters(ports):
        return {p['ifname']:p.get('stats64', p.get('stats', {})) for p in ports}
    a,b = counters(before),counters(after)
    for bond in expected.get('bonds', []):
        for member in bond['members']:
            port = member['interface']
            def delta(direction):
                start = a.get(port, {}).get(direction, {}).get('packets')
                end = b.get(port, {}).get(direction, {}).get('packets')
                return end-start if type(start) is int and type(end) is int and end>=start else None
            rows.append(dict(member, bond=bond['interface'], tx_packets=delta('tx'), rx_packets=delta('rx')))
    return dict(check='bond_counters', informational=True, counters=rows, status='collected', passed=True)
