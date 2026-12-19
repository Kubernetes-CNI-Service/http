"""Lossless decomposition of captured NVUE configuration, without IP inference."""
import copy
import ipaddress
import json
import pathlib
import re

import yaml
from jinja2 import Environment, PackageLoader, StrictUndefined


def flatten(value, path=()):
    if isinstance(value, dict) and value:
        result = {}
        for key, child in value.items():
            result.update(flatten(child, path + (key,)))
        return result
    return {path: value}


def expand(flat):
    root = {}
    for path, value in flat.items():
        if not path:
            return copy.deepcopy(value)
        target = root
        for key in path[:-1]:
            target = target.setdefault(key, {})
        target[path[-1]] = copy.deepcopy(value)
    return root


def variable(path):
    # Keep address-, identity-, neighbor- and service-related paths out of defaults,
    # even when their observed values happen to match across all devices.
    return (path[:2] == ('interface', 'lo') or
            path[:3] == ('router', 'bgp', 'autonomous-system') or
            path[:3] == ('router', 'bgp', 'router-id') or
            path[:2] == ('system', 'hostname') or
            path[:3] == ('nve', 'vxlan', 'source') or
            'neighbor' in path or 'address' in path or 'description' in path or
            'prefix-list' in path or 'aggregate-route' in path or
            'rd' in path or 'vni' in path or
            path[:3] == ('system', 'telemetry', 'label'))


def intersection(mappings):
    first = mappings[0]
    return {p: copy.deepcopy(v) for p, v in first.items()
            if not variable(p) and all(p in m and m[p] == v for m in mappings[1:])}


def load_reference(root):
    root = pathlib.Path(root)
    manifest = json.loads((root / 'manifest.json').read_text())
    devices = []
    for captured in manifest['devices']:
        name = captured['name']
        match = re.fullmatch(r'(leaf|spine)-p(\d+)-(?:su(\d+)-r(\d+)|s(\d+))', name)
        if not match:
            raise ValueError('不支持的 2-tier 样例设备名称：' + name)
        original = yaml.safe_load((root / name / 'nvue-running.yaml').read_text())
        if (not isinstance(original, list) or len(original) != 2 or
                set(original[0]) != {'header'} or set(original[1]) != {'set'}):
            raise ValueError(name + ': 不支持的 NVUE 文档结构')
        config = original[1]['set']
        if original[0]['header']['version'] != 'Cumulus Linux 5.17.0':
            raise ValueError(name + ': 当前参考模板仅验证 Cumulus 5.17.0')
        if config['system']['hostname'] != name:
            raise ValueError(name + ': hostname 与采集清单不一致')
        devices.append({'name': name, 'management_ip': captured['ip'],
                        'role': match[1], 'plane': int(match[2]),
                        'su': int(match[3]) if match[3] else None,
                        'index': int(match[4] if match[4] else match[5]),
                        'header': original[0]['header'], 'config': config})
    if len({d['name'] for d in devices}) != len(devices):
        raise ValueError('采集清单设备名重复')
    return sorted(devices, key=lambda d: d['name'])


def split_profiles(devices):
    flats = {d['name']: flatten(d['config']) for d in devices}
    common = intersection(list(flats.values()))
    roles = {}
    for role in sorted({d['role'] for d in devices}):
        group = [flats[d['name']] for d in devices if d['role'] == role]
        roles[role] = {p: v for p, v in intersection(group).items() if p not in common}
    specific = {d['name']: {p: v for p, v in flats[d['name']].items()
                           if p not in common and p not in roles[d['role']]}
                for d in devices}
    return common, roles, specific


def facts(devices, reference):
    by_name = {d['name']: d for d in devices}
    endpoints = {}
    observed = set()
    device_rows, overlay, services = [], [], []
    for d in devices:
        cfg = d['config']
        bgp = cfg['router']['bgp']
        device_rows.append([d['name'], d['role'], d['plane'], d['su'], d['index'],
                            d['management_ip'], bgp['router-id'],
                            cfg.get('nve', {}).get('vxlan', {}).get('source', {}).get('address'),
                            bgp['autonomous-system'], '5.17.0', None])
        for port, data in cfg['interface'].items():
            if not re.fullmatch(r'swp\d+(?:s\d+)?', port):
                continue
            match = re.fullmatch(r'to_((?:leaf|spine)-[^_]+)_(swp\d+(?:s\d+)?)',
                                 data.get('description', ''))
            if match:
                endpoints[(d['name'], port)] = (match[1], match[2],
                    ','.join(data.get('ipv4', {}).get('address', {})))
        lldp = json.loads((pathlib.Path(reference) / d['name'] / 'lldp.json').read_text())
        for group in lldp.get('lldp', []):
            for interface in group.get('interface', []):
                chassis = interface.get('chassis', [{}])[0]
                peer = chassis.get('name', [{}])[0].get('value', '').split('.')[0]
                peer_port = interface.get('port', [{}])[0].get('id', [{}])[0].get('value')
                if peer in by_name and peer_port:
                    observed.add(((d['name'], interface['name']), (peer, peer_port)))
        neighbors = cfg['vrf']['default']['router']['bgp'].get('neighbor', {})
        for address, data in neighbors.items():
            if data.get('peer-group') == 'overlay':
                overlay.append([d['name'], address, data.get('description', ''), 'reference'])
        for vrf, data in cfg['vrf'].items():
            if vrf != 'default':
                services.append([d['name'], vrf, ','.join(data.get('evpn', {}).get('vni', {})),
                                 data.get('router', {}).get('bgp', {}).get('rd', ''), 'reference'])
    links, seen, problems = [], set(), []
    for endpoint, (peer, peer_port, address) in sorted(endpoints.items()):
        other = (peer, peer_port)
        key = tuple(sorted((endpoint, other)))
        if key in seen:
            continue
        seen.add(key)
        reverse = endpoints.get(other)
        reciprocal = reverse is not None and reverse[:2] == endpoint
        if not reciprocal:
            problems.append('端口描述不双向匹配：' + repr(key))
        if peer not in by_name or by_name[endpoint[0]]['role'] == by_name[peer]['role']:
            problems.append('非 Leaf–Spine 链路：' + repr(key))
        other_address = reverse[2] if reverse else ''
        if reciprocal and address and other_address:
            a, b = ipaddress.ip_interface(address), ipaddress.ip_interface(other_address)
            if a.network != b.network or a.ip == b.ip or a.network.prefixlen != 31:
                problems.append('P2P 地址不匹配：' + repr(key))
        links.append([None, endpoint[0], endpoint[1], peer, peer_port, address,
                      other_address, reciprocal, (endpoint, other) in observed and
                      (other, endpoint) in observed, 'configured-reference'])
    return {'devices': device_rows, 'links': links, 'overlay': overlay,
            'services': services, 'topology_issues': problems}


def prepare(reference, output):
    output = pathlib.Path(output)
    # Reusing a populated output could leave stale device files behind.
    if output.exists() and any(output.iterdir()):
        raise ValueError('输出目录非空，请选择新目录：' + str(output))
    devices = load_reference(reference)
    common, roles, specific = split_profiles(devices)
    catalog = facts(devices, reference)
    env = Environment(loader=PackageLoader('spx_config', 'templates'),
                      undefined=StrictUndefined, keep_trailing_newline=True)
    env.filters['to_yaml'] = lambda value: yaml.safe_dump(
        value, sort_keys=False, allow_unicode=True, width=120).rstrip()
    template = env.get_template('nvue-5.17.yaml.j2')
    output.mkdir(parents=True, exist_ok=True)
    for sub in ['profiles', 'models', 'candidate']:
        (output / sub).mkdir()
    dump = lambda path, value: path.write_text(
        yaml.safe_dump(value, sort_keys=False, allow_unicode=True), encoding='utf-8')
    dump(output / 'profiles/common.yaml', expand(common))
    for role, values in roles.items():
        dump(output / ('profiles/' + role + '.yaml'), expand(values))
    verified = []
    for device in devices:
        name, role = device['name'], device['role']
        full = {**common, **roles[role], **specific[name]}
        cfg = expand(full)
        if cfg != device['config']:
            raise ValueError(name + ': 拆分还原失败')
        dump(output / ('profiles/' + name + '.yaml'), expand(specific[name]))
        (output / ('models/' + name + '.json')).write_text(json.dumps({
            'name': name, 'role': role, 'address_mode': 'reference-only',
            'header': device['header'], 'config': cfg}, indent=2, ensure_ascii=False))
        rendered = template.render(header=device['header'], config=cfg)
        if yaml.safe_load(rendered) != [{'header': device['header']}, {'set': device['config']}]:
            raise ValueError(name + ': 模板语义还原失败')
        (output / ('candidate/' + name + '.yaml')).write_text(rendered)
        verified.append(name)
    report = {'mode': 'reference-only', 'target_version': '5.17.0',
              'reference': str(pathlib.Path(reference).resolve()),
              'roundtrip_verified': verified, 'address_rules_status': 'pending',
              'topology_issues': catalog['topology_issues'],
              'counts': {'devices': len(devices), 'configured_links': len(catalog['links']),
                         'bidirectional_lldp_links': sum(row[8] for row in catalog['links']),
                         'common_fields': len(common),
                         'role_fields': {r: len(v) for r, v in roles.items()}}}
    (output / 'report.json').write_text(json.dumps(report, indent=2, ensure_ascii=False))
    (output / 'catalog.json').write_text(json.dumps(catalog, indent=2, ensure_ascii=False))
    return report

