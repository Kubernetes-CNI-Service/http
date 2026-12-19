"""Checks derived from the frozen two-tier AIR plan, never from the full cluster."""
from collections import defaultdict
from ipaddress import ip_interface, ip_network
import json
import re
import shlex


def _json(execute, command):
    reply = execute(command, 30)
    if reply['exit']:
        raise ValueError(reply.get('stderr') or 'Route query failed')
    return json.loads(reply['stdout'])


def _paths(item, groups, visited=()):
    """Resolve inline Linux multipath and shared nexthop objects."""
    if {'dead', 'linkdown'} & set(item.get('flags', [])) or item.get('blackhole'):
        return []
    if item.get('nexthops'):
        return [p for hop in item['nexthops'] for p in _paths(hop, groups, visited)]
    if 'gateway' in item or 'via' in item:
        via = item.get('gateway', item.get('via'))
        if isinstance(via, dict):
            via = via.get('host', via.get('addr'))
        return [dict(gateway=via, interface=item.get('dev'), weight=int(item.get('weight', 1)))]
    if item.get('group'):
        return [dict(path, weight=int(member.get('weight', 1)))
                for member in item['group'] for path in _paths({'nhid': member['id']}, groups, visited)]
    key = item.get('nhid')
    if key in groups and key not in visited:
        return _paths(groups[key], groups, visited + (key,))
    return []


def _weighted(prefix, paths, execute, result):
    """Sample the BGP attributes for one remote Leaf. VX may omit bandwidth."""
    command = "sudo -n vtysh -c 'show bgp ipv4 unicast " + str(ip_network(prefix)) + " json'"
    check = dict(check='weighted_ecmp', prefix=prefix, routes=paths, command=command,
                 informational=True, passed=False)
    result['checks'].append(check)
    try:
        data = _json(execute, command)
        bandwidth = {}
        for route in data['paths']:
            ext = route.get('extendedCommunity', {})
            value = ext.get('string', '') if isinstance(ext, dict) else str(ext)
            match = re.search(r'\bLB:\d+:([0-9.]+)\s*([KMGT]?)', value, re.I)
            if match and route.get('valid', True):
                for hop in route.get('nexthops', []):
                    bandwidth[hop.get('ip')] = float(match[1]) * 1000**' KMGT'.index(match[2].upper() or ' ')
        check.update(bandwidth=bandwidth, passed=True)
        if not all(bandwidth.get(p['gateway']) for p in paths):
            check.update(skipped=True, reason='missing_bandwidth_community')
            return
        total = sum(bandwidth[p['gateway']] for p in paths)
        weights = sum(p['weight'] for p in paths)
        # Allow one integer weight unit for quantization. Equal bandwidth needs equal weights.
        ratios = [bandwidth[p['gateway']] * weights / total for p in paths]
        ok = all(abs(p['weight'] - target) < 1 for p,target in zip(paths, ratios))
        if len(set(ratios)) > 1 and len({p['weight'] for p in paths}) == 1:
            ok = False
        if len(set(ratios)) == 1:
            ok = len({p['weight'] for p in paths}) == 1
        check.update(informational=False, passed=ok, expected_weights=ratios)
    except Exception as error:
        check['error'] = str(error)[:512]


def inspect_underlay(expected, topology, required, excluded, execute, result, reference):
    routes = _json(execute, 'ip -j -4 route show table all')
    own = expected.get('loopback')
    peers = {ip: p for ip,p in expected.get('peer_details', {}).items() if p['kind'] == 'underlay'}
    destinations = {p.get('loopback'): name for name,p in (topology or {}).items() if p.get('loopback')}
    observed = {}
    for r in routes:
        if r.get('dst') in (None, 'default') or r.get('type','unicast') not in ('unicast','local'):
            continue
        prefix = str(ip_network(r['dst'], strict=False))
        local = prefix == own or not own and r.get('type') == 'local'
        if local:
            if r.get('table','local') not in ('local',255,'255') or r.get('dev','lo') != 'lo':
                continue
        elif (r.get('table','main') not in ('main',254,'254') or r.get('type') == 'local'
              or str(r.get('protocol', '' if peers else 'bgp')) not in ('bgp','186')):
            continue
        observed[prefix] = r
    missing = sorted(set(required) - observed.keys())
    result['checks'].append(dict(check='loopback_routes', passed=not missing, missing=missing,
        expected=len(required), up=len(required)-len(missing), excluded_same_asn_spines=excluded, reference=reference))
    if not peers:
        return
    groups = {}
    if any('nhid' in observed.get(p,{}) and not _paths(observed[p], {}) for p in required):
        groups = {g['id']:g for g in _json(execute, 'ip -j nexthop show')}
    bgp = expected['verification_config']['vrf'].get('default',{}).get('router',{}).get('bgp',{})
    limit = int(bgp.get('address-family',{}).get('ipv4-unicast',{}).get('multipaths',{}).get('ebgp',len(peers)))
    rows = []
    sample = None
    for prefix in required:
        if prefix == own:
            continue
        target = destinations.get(prefix)
        # Directly attached peer loopbacks only use that peer's parallel links.
        wanted = {ip:p['interface'] for ip,p in peers.items() if p['node']==target}
        remote = not wanted
        if remote:
            wanted = {ip:p['interface'] for ip,p in peers.items()}
        hops = _paths(observed.get(prefix,{}), groups)
        count = min(limit, len(wanted))
        valid = {p['gateway'] for p in hops if p['gateway'] in wanted and
                 p['interface']==wanted[p['gateway']] and p['weight']>0}
        passed = len(valid)==len(hops)==count
        rows.append(dict(prefix=prefix, target=target, expected=count, up=len(valid),
                         paths=hops, passed=passed, allowed=wanted if not passed else None))
        if remote and count>1 and passed and sample is None:
            sample = (prefix,hops)
    result['checks'].append(dict(check='fabric_ecmp', passed=bool(rows) and all(r['passed'] for r in rows),
        routes=rows, expected=len(rows), up=sum(r['passed'] for r in rows)))
    if sample:
        _weighted(*sample, execute, result)
    result['checks'].append(dict(check='adaptive_routing', skipped=True, reason='vx_no_asic'))


def _nlri(data):
    if isinstance(data, list):
        for item in data:
            yield from _nlri(item)
    elif isinstance(data, dict):
        for key, value in data.items():
            if '[5]:' in key or '[2]:' in key:
                yield key, value
            elif isinstance(value, (dict,list)):
                yield from _nlri(value)


def _vteps(data):
    if isinstance(data,list):
        for entry in data:
            yield from _vteps(entry)
    elif isinstance(data,dict) and data.get('valid',True) and not data.get('stale'):
        for hop in data.get('nexthops',[]):
            if hop.get('ip'):
                yield hop['ip']
        yield from _vteps(data.get('paths',[]))


def _advertisements(name, topology, links):
    node = topology[name]
    scope = set(node.get('plane_loopbacks', []))
    active = defaultdict(set)
    hosts = {}
    for link in links:
        leaf = topology.get(link.get('leaf'), {})
        if not leaf.get('loopback') or leaf['loopback'] not in scope:
            continue
        addr = ip_interface(link['host_ip'])
        tenant = link.get('tenant','tenant01')
        if link.get('vf_mac'):
            hosts[str(addr.ip)] = link['vf_mac'].lower()
        vrf = leaf['verification_config']['vrf'].get(tenant,{})
        af = vrf.get('router',{}).get('bgp',{}).get('address-family',{}).get('ipv4-unicast',{})
        aggregate = next((p for p in af.get('aggregate-route',{}) if addr.ip in ip_network(p)),None)
        if link['leaf'] != name:
            active[tenant,aggregate or str(addr.network)].add(leaf['loopback'].split('/')[0])
    return active,hosts


def inspect_evpn(name, topology, links, data, execute, result):
    expected = topology[name]
    active,hosts = _advertisements(name,topology,links)
    entries = defaultdict(set)
    bindings = []
    for key, paths in _nlri(data):
        match = re.search(r'\[5\]:\[\d+\]:\[(\d+)\]:\[([0-9.]+)\]',key)
        if match:
            entries[str(ip_network(f'{match[2]}/{match[1]}',strict=False))].update(_vteps(paths))
        match = re.search(r'\[2\]:\[\d+\]:\[48\]:\[([0-9a-fA-F:]+)\]:\[32\]:\[([0-9.]+)\]',key)
        if match and match[2] in hosts:
            bindings.append(dict(address=match[2], mac=match[1].lower(), expected=hosts[match[2]],
                                 passed=match[1].lower()==hosts[match[2]]))
    # A switch-only plan may legitimately have no advertised host prefixes.
    empty_ok = not links and bool(expected.get('verification_config')) and isinstance(data,dict) and data.get('numPrefix')==0
    present = isinstance(data,dict) and (int(data.get('numPrefix') or 0)>0 or any(entries.values()) or empty_ok)
    result['checks'].append(dict(check='evpn_table', passed=present,
        prefixes=data.get('numPrefix') if isinstance(data,dict) else None,
        paths=data.get('numPaths') if isinstance(data,dict) else None))
    result['checks'].append(dict(check='evpn_type2', routes=bindings, skipped=not bindings,
        reason='no_host_macip' if not bindings else None, passed=all(row['passed'] for row in bindings)))
    rows = [dict(tenant=t,prefix=p,expected=sorted(v),observed=sorted(entries[p]),passed=entries[p]==v)
            for (t,p),v in sorted(active.items())]
    result['checks'].append(dict(check='evpn_type5', routes=rows, expected=len(rows),
        up=sum(r['passed'] for r in rows), skipped=not rows, reason='no_remote_hosts' if not rows else None,
        passed=all(r['passed'] for r in rows)))
    if expected['role']!='leaf' or not active:
        return
    for tenant in sorted({t for t,p in active} & expected['verification_config']['vrf'].keys()):
        if not re.fullmatch(r'[\w.-]+',tenant):
            raise ValueError('Invalid VRF name')
        required = {p for t,p in active if t==tenant}
        command = "sudo -n vtysh -c 'show bgp vrf "+tenant+" ipv4 unicast json'"
        check = dict(check='tenant_bgp', tenant=tenant, command=command, passed=False)
        result['checks'].append(check)
        try:
            bgp = _json(execute,command)['routes']
            learned = {p for p in required if any(path.get('valid',True) and not path.get('stale')
                       for path in bgp.get(p,[]))}
            check.update(expected=len(required), up=len(learned), missing=sorted(required-learned),
                         passed=learned==required)
        except Exception as error:
            check['error']=str(error)[:512]
        command = 'ip -j -4 route show vrf '+shlex.quote(tenant)
        check = dict(check='tenant_fib',tenant=tenant,command=command,passed=False)
        result['checks'].append(check)
        try:
            routes = _json(execute,command)
            installed = {str(ip_network(r['dst'],strict=False)) for r in routes
                         if r.get('dst') not in (None,'default') and r.get('type','unicast')=='unicast'
                         and str(r.get('protocol')) in ('bgp','186')}
            check.update(expected=len(required),up=len(required & installed),missing=sorted(required-installed),
                         passed=required<=installed)
        except Exception as error:
            check['error']=str(error)[:512]
