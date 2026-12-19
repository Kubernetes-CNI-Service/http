"""Expand a two-tier fabric into offline NVUE candidates and auditable tables."""
import copy
import csv
from concurrent.futures import FIRST_COMPLETED, ProcessPoolExecutor, wait
from functools import lru_cache
from dataclasses import asdict
from importlib.resources import files
from ipaddress import ip_interface, ip_network
import json
import multiprocessing
import os
import pathlib
import tempfile

import yaml

from .network_modes import network_mode
from .network_modes.common import loopback_blocks
from .naming import host_device, switch_devices
from .routing import apply_ra24_routing, apply_underlay_policy, leaf_asn, spine_asn, underlay_peer_group
from .planning import host_ids_for_leaf
from .parameters import apply_parameters, resolve_device_parameters
from .commands import render_commands
from .custom_settings import enabled_commands
from .nvset2yaml import apply_commands
from .lld import render_lld
from .target import CUMULUS_SERIES, RA_24
from .templating import template_environment
from .telemetry import apply_step_time_estimation, apply_telemetry, counter_histogram, telemetry_summary


SAFE_LOADER = getattr(yaml, 'CSafeLoader', yaml.SafeLoader)


def generation_workers(value, device_count):
    """Bound automatic concurrency by CPU affinity and container CPU quotas."""
    if value == 'auto':
        cpus = os.cpu_count() or 1
        if hasattr(os, 'sched_getaffinity'):
            try:
                cpus = min(cpus, len(os.sched_getaffinity(0)))
            except OSError:
                pass
        try:
            quota, period = pathlib.Path('/sys/fs/cgroup/cpu.max').read_text().split()
            if quota != 'max':
                cpus = min(cpus, max(1, (int(quota) + int(period) - 1) // int(period)))
        except (OSError, ValueError, ZeroDivisionError):
            pass
        return max(1, min(8, cpus, device_count))
    if isinstance(value, str) and value.isascii() and value.isdecimal():
        value = int(value)
    if type(value) is not int or not 1 <= value <= 32:
        raise ValueError('workers 必须为 auto 或 1–32 的整数')
    return min(value, max(1, device_count))


@lru_cache(maxsize=2)
def profile(role, series=CUMULUS_SERIES):
    source = json.loads(files('spx_config').joinpath('profiles', role + '-' + series + '.json').read_text())
    snippet_templates = source.pop('snippet_templates', {})
    if snippet_templates:
        env = template_environment()
        snippets = source['config']['system']['config']['snippet']
        for name, template_name in snippet_templates.items():
            content = env.get_template(template_name).render()
            snippets[name] = {'content': content, **snippets[name]}
    return source


def _config(device, hardware, target, underlay_family):
    source = profile(device['role'], target['profile_series'])
    cfg = copy.deepcopy(source['config'])
    cfg['system']['hostname'] = device['hostname']
    cfg['system'].setdefault('telemetry', {})['label'] = {
        'plane': {'description': str(device['plane_id'])},
        'switch_type': {'description': device['role']},
    }
    if device['role'] == 'leaf':
        for key in ['su_id', 'rail_id', 'leaf_in_rail']:
            cfg['system']['telemetry']['label'][key] = {'description': str(device[key])}
    router_id = device.get('router_id', device['loopback'].split('/')[0])
    apply_underlay_policy(cfg, 'two-tier', device['role'], router_id, device['asn'],
                          family=underlay_family.name)
    lo = {'type': 'loopback', 'ipv4': {'address': {f'{router_id}/32': {}}}}
    if underlay_family.name == 'ipv6':
        lo['ipv6'] = {'address': {device['loopback']: {}}}
    cfg['interface']['lo'] = lo
    groups = hardware.port_groups(device['role'])
    if len({g['breakout'] for g in groups}) == 1:
        cfg['interface']['swp1-64'] = {'link': {'breakout': {str(groups[0]['breakout']) + 'x': {}}}}
    else:
        for group in groups:
            name = f'swp{group["first"]}-{group["last"]}'
            cfg['interface'][name] = {'link': {'breakout': {str(group['breakout']) + 'x': {}}}}
    uplinks = set(hardware.partition('leaf')['uplinks'])
    for group in groups:
        port_defaults = copy.deepcopy(source['port_defaults'])
        histograms = port_defaults['telemetry']['histogram']
        histograms.pop('counter', None)
        port_defaults['telemetry']['histogram'] = {
            'counter': counter_histogram(group['speed'], target['profile_series']), **histograms}
        for port in hardware.ports(group['first'], group['last'], group['breakout']):
            cfg['interface'][port] = copy.deepcopy(port_defaults)
            link = {'state': {'down': {}}}
            if target['ra_version'] != RA_24:
                link['speed'] = group['speed']
            cfg['interface'][port].update({'type': 'swp', 'link': link})
            if device['role'] == 'spine' or port in uplinks:
                cfg['interface'][port]['router'] = {'adaptive-routing': {'state': 'enabled'}}
    bgp = cfg['vrf']['default']['router']['bgp']
    bgp['neighbor'] = {}
    return cfg


def _activate(cfg, port, address, description, vrf=None, address_family='ipv4'):
    data = cfg['interface'][port]
    if data['link']['state'] != {'down': {}}:
        raise ValueError('重复分配端口：' + port)
    data['link']['state'] = {'up': {}}
    data['description'] = description
    data[address_family] = {'address': {address: {}}}
    if vrf:
        data['vrf'] = vrf


def _neighbor(cfg, address, peer_group, description):
    neighbors = cfg['vrf']['default']['router']['bgp']['neighbor']
    if address in neighbors:
        raise ValueError('重复 BGP 邻居：' + address)
    neighbors[address] = {'type': 'numbered', 'peer-group': peer_group,
                          'description': description}


def validate_loopback_links(spec, plan, parallel):
    overrides = [(key, ip_interface(values['loopback']).ip) for key, values in spec.devices.items()
                 if 'loopback' in values]
    _validate_link_spans(spec, plan, parallel, overrides, 'Loopback')


def _validate_link_spans(spec, plan, parallel, addresses, label):
    if not addresses:
        return
    mode = network_mode(spec.network_mode)
    fabric, host = mode.underlay_family(spec), mode.host_family(spec)
    fabric_spans = ((fabric.fabric_link(spine, 0).subnet,
                     fabric.fabric_link(spine, plan.leaves_per_plane * parallel - 1).subnet)
                    for spine in range(plan.spine_id_start, plan.spine_id_start + plan.spine_count))
    # Pure L3 can suppress a loopback /32 or /128 inside a summary-only Host range.
    host_spans = ((host.host_link(rail, su, 0).subnet,
                   host.host_link(rail, su, spec.hosts_per_su - 1).subnet)
                  for rail in range(plan.rail_count)
                  for su in range(plan.su_id_start, plan.su_id_start + plan.su_count))
    for pool, spans, link_type in ((fabric.fabric_pool, fabric_spans, 'Leaf–Spine'),
                                   (host.host_pool, host_spans, 'Host–Leaf')):
        network = ip_network(pool)
        candidates = [(key, ip) for key, ip in addresses if ip in network]
        if not candidates:
            continue
        for first, last in spans:
            start, end = ip_network(first), ip_network(last)
            use_summary = label == 'Loopback' and link_type == 'Host–Leaf' and not mode.has_overlay
            if use_summary:
                start = end = start.supernet(new_prefix=host.summary_length)
            for key, ip in candidates:
                if start.network_address <= ip <= end.broadcast_address:
                    scope = '汇总' if use_summary else '接线'
                    raise ValueError(f'{key}：{label} {ip} 与 {link_type} {scope}网段冲突')


def validate_layout(spec):
    """Validate port counts and bandwidth before allocating device configurations."""
    plan = spec.size.to_plan()
    hardware = spec.hardware
    leaf_ports = hardware.partition('leaf')
    spine_ports = hardware.partition('spine')
    pair_limit = min(len(leaf_ports['uplinks']) // plan.spine_count,
                     len(spine_ports['downlinks']) // plan.leaves_per_plane)
    parallel = pair_limit if spec.links_per_pair is None else spec.links_per_pair
    if parallel < 1 or parallel > pair_limit:
        raise ValueError(f'端口容量不足：每对 Leaf–Spine 最多 {pair_limit} 条链路，要求 {parallel}')
    largest_partition = (spec.hosts_per_su + plan.leaves_per_rail - 1) // plan.leaves_per_rail
    if largest_partition > len(leaf_ports['downlinks']):
        raise ValueError('Host 数超出 Leaf 下联容量，请增加同 Rail 的 Leaf 数或修改 breakout')
    host_speed = hardware.speed_gbps('leaf', 'downlinks')
    fabric_speed = hardware.speed_gbps('leaf', 'uplinks')
    downlink_bandwidth = largest_partition * host_speed
    uplink_bandwidth = plan.spine_count * parallel * fabric_speed
    if downlink_bandwidth > uplink_bandwidth:
        raise ValueError('当前接线的 Leaf 上联带宽小于 Host 下联带宽，不满足 1:1 non-blocking')
    validate_loopback_links(spec, plan, parallel)
    return {'leaf_ports': leaf_ports, 'spine_ports': spine_ports, 'parallel': parallel,
            'largest_partition': largest_partition, 'host_speed_gbps': host_speed,
            'fabric_speed_gbps': fabric_speed, 'downlink_bandwidth_gbps': downlink_bandwidth,
            'uplink_bandwidth_gbps': uplink_bandwidth}


def ra24_pfc_status(spec, layout):
    if spec.network_mode == 'pure_l3':
        return 'lossless_defaults'
    if {layout['host_speed_gbps'], layout['fabric_speed_gbps']} == {400} and spec.interconnect_cable_length_status == 'within_100m':
        return 'evpn_400g_up_to_100m'
    return 'site_values_required'


def build_fabric(spec, planes=None, device_names=None):
    from .management import apply_management
    mode = network_mode(spec.network_mode)
    underlay_family, host_family = mode.underlay_family(spec), mode.host_family(spec)
    layout = validate_layout(spec)
    ra24 = spec.ra_version == RA_24
    pfc_status = ra24_pfc_status(spec, layout) if ra24 else None
    plan, hardware = spec.size.to_plan(), spec.hardware
    leaf_ports, spine_ports = layout['leaf_ports'], layout['spine_ports']
    parallel, largest_partition = layout['parallel'], layout['largest_partition']
    selected_planes = list(range(plan.fabric.plane_count)) if planes is None else list(planes)
    if not selected_planes or len(set(selected_planes)) != len(selected_planes):
        raise ValueError('输出 Plane 必须非空且不能重复')
    for plane in selected_planes:
        plan.fabric.validate_plane(plane)
    all_devices = switch_devices(spec)
    devices = [d for d in all_devices if d['plane_id'] in selected_planes]
    selected = None if device_names is None else set(device_names)
    if selected is not None:
        # Preserve collision checks for links whose two endpoints are both omitted.
        management = [(d['hostname'], ip_interface(d['management']['ip']).ip)
                      for d in devices if d['management']['ip']]
        _validate_link_spans(spec, plan, parallel, management, '管理地址')
        unknown = selected - {d['hostname'] for d in devices}
        if not selected or unknown:
            raise ValueError('输出设备为空或不在建模范围：' + repr(unknown))
    # All IDs, peer addresses, parameter scopes and capacity remain cluster-wide.
    indexed = {}
    for device in devices:
        device['asn'] = leaf_asn(device['leaf_id']) if device['role'] == 'leaf' else spine_asn('two-tier')
        device['overlay_participant'] = mode.overlay_participant(spec, device)
        # Two-tier top Spines have no uplinks. Leaf counts include every used
        # parallel link in the full plan, even for a filtered review export.
        uplink_count = plan.spine_count * parallel if device['role'] == 'leaf' else 0
        parameters = resolve_device_parameters(spec, device, uplink_count)
        key = ((device['plane_id'], 'leaf', device['leaf_id']) if device['role'] == 'leaf'
               else (device['plane_id'], 'spine', device['spine_id']))
        indexed[key] = device
        if selected is not None and device['hostname'] not in selected:
            device['public_parameters'] = parameters
            continue
        device['config'] = _config(device, hardware, spec.target, underlay_family)
        apply_management(device['config'], device['management'])
        if spec.mac.enabled and device['role'] == 'leaf':
            device['host_vfs'] = []
            for ordinal, port in enumerate(leaf_ports['downlinks']):
                port_id = ordinal + spec.mac.port_id_start
                device['config']['interface'][port]['link']['mac-address'] = spec.mac.leaf_mac(
                    device['leaf_id'], port_id)
        device['public_parameters'] = parameters
        mode.initialize_switch(spec, device)
        apply_parameters(device['config'], device['public_parameters'], underlay_unicast=underlay_family.unicast)
        if ra24 and (pfc_status != 'evpn_400g_up_to_100m' or
                     device['config']['qos']['roce']['state'] != 'enabled'):
            device['config']['qos'].pop('pfc', None)
        apply_telemetry(device['config'], device['public_parameters']['telemetry_enabled'],
                        spec.target['profile_series'])
    links, host_links, address_rows = [], [], []
    host_owners = {host: (leaf_index, mode.host_domain(spec, host).name)
                   for leaf_index in range(plan.leaves_per_rail)
                   for host in host_ids_for_leaf(spec.hosts_per_su, leaf_index, plan.leaves_per_rail)}
    aggregate_cache = {}
    for device in devices:
        cfg = device.get('config')
        plane = device['plane_id']
        address_rows.append([plane, device['hostname'], 'lo', 'loopback', device['loopback']])
        if 'router_id' in device:
            address_rows.append([plane, device['hostname'], 'lo', 'bgp-router-id', f"{device['router_id']}/32"])
        if device['management']['ip']:
            address_rows.append([plane, device['hostname'], 'eth0', 'management', device['management']['ip']])
        if device['role'] != 'leaf':
            continue
        name = device['hostname']
        for spine_ordinal in range(plan.spine_count):
            spine_id = plan.spine_id_start + spine_ordinal
            peer = indexed[(plane, 'spine', spine_id)]
            if cfg is None and 'config' not in peer:
                continue
            for lane in range(parallel):
                link_index = device['leaf_ordinal'] * parallel + lane
                port = leaf_ports['uplinks'][spine_ordinal * parallel + lane]
                peer_port = spine_ports['downlinks'][link_index]
                addresses = underlay_family.fabric_link(spine_id, link_index)
                if cfg is not None:
                    _activate(cfg, port, addresses.a_address, f'to_{peer["hostname"]}_{peer_port}',
                              address_family=underlay_family.name)
                    _neighbor(cfg, addresses.b_address.split('/')[0],
                              underlay_peer_group(plan.fabric.topology, 'leaf', 'spine'),
                              f'to_{peer["hostname"]}_{peer_port}')
                if 'config' in peer:
                    _activate(peer['config'], peer_port, addresses.b_address, f'to_{name}_{port}',
                              address_family=underlay_family.name)
                    _neighbor(peer['config'], addresses.a_address.split('/')[0],
                              underlay_peer_group(plan.fabric.topology, 'spine', 'leaf'),
                              f'to_{name}_{port}')
                links.append([plane, name, port, peer['hostname'], peer_port,
                              spine_id, link_index, addresses.a_address, addresses.b_address])
                address_rows += [[plane, name, port, 'fabric-p2p', addresses.a_address],
                                 [plane, peer['hostname'], peer_port, 'fabric-p2p', addresses.b_address]]
        for spine_id in spec.overlay_spines:
            peer = indexed[(plane, 'spine', spine_id)]
            if cfg is not None:
                _neighbor(cfg, peer['loopback'].split('/')[0], 'overlay', f'to_{peer["hostname"]}_lo')
            if 'config' in peer:
                _neighbor(peer['config'], device['loopback'].split('/')[0], 'overlay', f'to_{name}_lo')
        if cfg is None:
            continue
        hosts = host_ids_for_leaf(spec.hosts_per_su, device['leaf_in_rail'], plan.leaves_per_rail)
        tenant_hosts = {t.name: [] for t in mode.domains(spec)}
        for port_index, host_id in enumerate(hosts):
            port = leaf_ports['downlinks'][port_index]
            host = host_device(spec, device['su_id'], host_id)['hostname']
            host_interface = f'eth_p{plane}_r{device["rail_id"]}'
            tenant = mode.host_domain(spec, host_id)
            addresses = host_family.host_link(device['rail_id'], device['su_id'], host_id)
            _activate(cfg, port, addresses.b_address, f'to_{host}_{host_interface}', tenant.name,
                      address_family=host_family.name)
            if spec.mac.enabled:
                device['host_vfs'].append({'host': host, 'host_id': host_id,
                    'plane': plane, 'su_id': device['su_id'], 'rail_id': device['rail_id'],
                    'interface_label': host_interface, 'vf_mac': spec.mac.vf_mac(host_id, device['rail_id']),
                    'leaf': name, 'leaf_port': port, 'leaf_mac': cfg['interface'][port]['link']['mac-address'],
                    'host_ip': addresses.a_address, 'leaf_ip': addresses.b_address})
            tenant_hosts[tenant.name].append(host_id)
            host_links.append([plane, device['su_id'], device['rail_id'], host_id, host,
                               host_interface, name, port, addresses.a_address,
                               addresses.b_address, tenant.name, tenant.vni])
            address_rows += [[plane, host, host_interface, 'host-p2p', addresses.a_address],
                             [plane, name, port, 'host-p2p', addresses.b_address]]
        key = (device['rail_id'], device['su_id'])
        if key not in aggregate_cache:
            aggregate_cache[key] = host_family.aggregate_routes(*key, host_owners)
        mode.configure_leaf(spec, device, tenant_hosts, aggregate_cache[key],
                            profile('leaf', spec.target['profile_series'])['tenant_template'])
        if ra24:
            apply_step_time_estimation(cfg, leaf_ports['downlinks'][:len(hosts)])
    if ra24:
        for device in devices:
            if 'config' in device:
                apply_ra24_routing(device['config'], evpn=mode.has_overlay)
    mac_by_position, mac_in_plane = {}, {}
    if spec.mac.enabled:
        for device in devices:
            if device['role'] != 'leaf':
                continue
            for index,port in enumerate(leaf_ports['downlinks']):
                mac = (device['config']['interface'][port]['link']['mac-address'] if 'config' in device
                       else spec.mac.leaf_mac(device['leaf_id'],index+spec.mac.port_id_start))
                position = (device['leaf_id'], port)
                if position in mac_by_position and mac_by_position[position] != mac:
                    raise ValueError('跨 Plane 对应 Leaf 下联 MAC 不一致')
                key = (device['plane_id'], mac)
                if key in mac_in_plane:
                    raise ValueError('同 Plane 的 Leaf 下联 MAC 重复：' + mac)
                mac_by_position[position] = mac
                mac_in_plane[key] = position
    seen = {}
    for row in address_rows:
        key = (row[0], str(ip_interface(row[4]).ip))
        if key in seen:
            raise ValueError('同 Plane 内地址冲突：' + repr((seen[key], row)))
        seen[key] = row
    report = {'topology': 'two-tier', 'target_model': spec.switch_model, 'cumulus_version': spec.cumulus_version,
              'ra_version': spec.ra_version, 'platform': spec.platform, 'profile_id': spec.target['profile_id'],
              'plane_count': plan.fabric.plane_count,
              'hosts_per_su': spec.hosts_per_su,
              'hosts_per_leaf': spec.hosts_per_leaf,
              'hosts_per_leaf_min': spec.hosts_per_leaf_range[0],
              'hosts_per_leaf_max': spec.hosts_per_leaf_range[1],
              'fabric_address_family': spec.fabric_address_family,
              'underlay_address_family': spec.underlay_address_family,
              'overlay_address_family': spec.overlay_address_family,
              'template_name': spec.target['template_name'],
              'host_address_family': spec.host_address_family,
              'network_mode': spec.network_mode,
              'underlay_ecmp': {
                  role: sorted({d['public_parameters']['bgp_multipaths']
                                for d in devices if d['role'] == role})
                  for role in ('leaf', 'spine')},
              'tenant_ecmp': sorted({d['public_parameters']['tenant_bgp_multipaths']
                                     for d in devices if d['role'] == 'leaf'}) if mode.has_overlay else [],
              'telemetry': telemetry_summary(devices),
              'host_subnets': {'pool': host_family.host_pool, 'scope': f'local Rail /{host_family.rail_prefix_length}',
                               'prefix_list': 'host_subnets', 'max_prefix_len': host_family.host_prefix_length,
                               'route_map': 'host_subnets' if mode.has_overlay else 'host_subnets_and_lo',
                               'redistribution': 'Tenant connected routes' if mode.has_overlay else
                                                 'default VRF connected Host and Loopback routes'},
              'fabric_subnets': {'pool': underlay_family.fabric_pool, 'prefix_length': underlay_family.fabric_prefix_length},
              'loopback_pool': underlay_family.loopback_pool,
              'loopback_prefix_length': underlay_family.loopback_prefix_length,
              'loopback_scope': 'cluster-unique; Dedicated subnet per Plane, Leaf then Spine'
                                if underlay_family.loopback_subnets else
                                'cluster-unique; Role, then Plane' if underlay_family.name == 'ipv6' else
                                'cluster-unique; Plane, then Leaf, then Spine',
              'loopback_blocks': loopback_blocks(plan, underlay_family),
              'loopback_overrides': {d['hostname']: d['loopback'] for d in all_devices
                                     if 'loopback' in spec.devices.get(d['device_key'], {})},
              'bgp_lldp': {'host_dependency': 'DOCA XPlane required; host configuration planning only',
                           'scope': f'Leaf Tenant {host_family.name.replace("ipv", "IPv")} EVPN unreachability' if mode.has_overlay else
                                    f'default VRF {host_family.name.replace("ipv", "IPv")} unreachability on all underlay peers',
                           'lldp_max_limit': 100000},
              'dc_pic': {'enabled': not mode.has_overlay, 'vrf': 'default',
                         'advertise_origin': 'leaf', 'nhg_per_origin': 'all switches'},
              'interconnect_cable_length': {
                  'status': spec.interconnect_cable_length_status,
                  'long_cable_pfc': 'not automatically configured; confirm actual cable lengths and PFC buffers'},
              'host_aggregation': {'scope': f'per Leaf and Tenant, within SU/Rail /{host_family.summary_length}' if mode.has_overlay else
                                            f'per Leaf in default VRF, within SU/Rail /{host_family.summary_length}',
                                   'summary_only': True, 'overlap_between_owners': False,
                                   'unused_addresses': 'may be included within the same SU/Rail'},
              'breakout': hardware.breakout_for('leaf', 'downlinks')
                  if hardware.breakout_for('leaf', 'downlinks') == hardware.breakout_for('leaf', 'uplinks') else 'mixed',
              'host_breakout': hardware.breakout_for('leaf', 'downlinks'),
              'fabric_breakout': hardware.breakout_for('leaf', 'uplinks'),
              'host_link_speed': str(layout['host_speed_gbps']) + 'G',
              'link_speed': str(layout['fabric_speed_gbps']) + 'G', 'links_per_pair': parallel,
              'spine_downlink_physical_ports': hardware.port_groups('spine')[0]['last'],
              'port_groups': {role: hardware.port_groups(role) for role in ('leaf', 'spine')},
              'leaf_downlink_bandwidth_gbps_max': layout['downlink_bandwidth_gbps'],
              'leaf_uplink_bandwidth_gbps': layout['uplink_bandwidth_gbps'],
              'leaf_downlink_uplink_ratio': layout['downlink_bandwidth_gbps'] / layout['uplink_bandwidth_gbps'],
              'device_count': len(devices), 'fabric_link_count': len(selected_planes)*plan.leaves_per_plane*plan.spine_count*parallel,
              'modeled_planes': selected_planes,
              'modeled_device_count': len(devices),
              'leaf_id_start': plan.leaf_id_start, 'spine_id_start': plan.spine_id_start,
              'su_id_start': plan.su_id_start, 'loopback_offset': plan.loopback_offset,
              'host_link_count': len(selected_planes)*plan.su_count*plan.rail_count*spec.hosts_per_su, 'overlay_spines': list(spec.overlay_spines),
              'address_conflicts': 0, 'vtep': 'loopback' if mode.has_overlay else 'disabled',
              'leaf_uplinks_used': plan.spine_count * parallel,
              'leaf_uplinks_available': len(leaf_ports['uplinks']),
              'spine_downlinks_used': plan.leaves_per_plane * parallel,
              'spine_downlinks_available': len(spine_ports['downlinks']),
              'max_host_ports_used_per_leaf': largest_partition,
              'validation_scope': 'offline model, YAML and command serialization checks; not applied to a switch',
              'profile_source': ('RA 2.4 East-West policy applied to the shared SN5610 base; Cumulus 5.19.0 offline candidate'
                                 if ra24 else 'Cumulus 5.18 offline target derived from collected virtual '
                                 'Cumulus 5.17.0 reference; target NVUE schema and SN5610 validation pending'),
              'host_distribution': 'contiguous balanced partitions, lower Host IDs on lower Leaf indices',
              'fabric_order': 'SU, Rail, Leaf within Rail, parallel link index',
              'management': {'subnet': spec.management_subnet, 'gateway': spec.management_gateway,
                  'allocation': 'switch_id order, excluding network/broadcast/gateway; cluster-unique',
                  'static_devices': sum(d['management']['mode'] == 'static' for d in devices),
                  'dhcp_devices': sum(d['management']['mode'] == 'dhcp' for d in devices)},
              'unused_ports': 'administratively down; role-specific physical port groups retained'}
    report['mac'] = {'enabled': spec.mac.enabled, 'leaf_oui': spec.mac.leaf_oui,
                     'vf_oui': spec.mac.effective_vf_oui, 'port_id_start': spec.mac.port_id_start,
                     'leaf_id_bits': spec.mac.leaf_port_id_bits, 'port_id_bits': spec.mac.leaf_port_id_bits,
                     'vf_host_id_bits': spec.mac.vf_host_id_bits,
                     'cross_plane_consistency': 'checked for modeled planes' if spec.mac.enabled else 'disabled',
                     'leaf_mac_conflicts': 0,
                     'vf_scope': 'SU-local host_id and rail_id; repeated across SUs and Planes',
                     'host_vf_configuration': 'planning only; host-side configuration is outside this stage'}
    if ra24:
        report['ra_2_4'] = {'pfc': pfc_status,
            'bfd_interval_ms': 100, 'bfd_detect_multiplier': 3, 'bfd_offload_mode': 'kernel',
            'bfd_policer_packets_per_session': 40, 'step_time_batch_interval_s': 90,
            'gr_restart_s': 240 if mode.has_overlay else 180,
            'gr_stale_routes_s': 600 if mode.has_overlay else 360}
    if selected is not None:
        devices = [d for d in devices if d['hostname'] in selected]
        host_endpoints = {(r[0], r[4], r[5]) for r in host_links}
        address_rows = [r for r in address_rows if r[1] in selected or tuple(r[:3]) in host_endpoints]
    return devices, links, host_links, address_rows, report


def _write_device(device, stage, cumulus_version, template):
    rendered = template.render(config=device['config'], cumulus_version=cumulus_version)
    document = yaml.load(rendered, Loader=SAFE_LOADER)
    if document != [{'set': device['config']}]:
        raise ValueError(device['hostname'] + '：YAML 语义校验失败')
    additions = enabled_commands(device['public_parameters'])
    if additions:
        merged = apply_commands(document[0]['set'], additions, cumulus_version.rsplit('.', 1)[0])
        document = [{'set': merged}]
        rendered = ('# Cumulus ' + cumulus_version + ' candidate, including common nv set overrides.\n' +
                    yaml.safe_dump(document, sort_keys=False, allow_unicode=True, width=120))
        device = {**device, 'config': merged}
    (stage / 'configs' / (device['hostname'] + '.yaml')).write_text(rendered)
    commands, snippet = render_commands(document, device['hostname'], cumulus_version)
    (stage / 'nv-set' / (device['hostname'] + '.sh')).write_text(commands)
    if snippet:
        (stage / 'snippets' / (device['hostname'] + '.yaml')).write_text(
            yaml.safe_dump(snippet, sort_keys=False, allow_unicode=True))
    (stage / 'models' / (device['hostname'] + '.json')).write_text(
        json.dumps(device, indent=2, ensure_ascii=False))


def _init_render_worker(stage, cumulus_version, template_name):
    # Each spawned process compiles its own templates once and writes disjoint files.
    global _render_context
    _render_context = (stage, cumulus_version,
                       template_environment().get_template(template_name))


def _render_device_worker(device):
    _write_device(device, *_render_context)


def _write_devices(devices, stage, cumulus_version, template_name, workers):
    if workers == 1:
        template = template_environment().get_template(template_name)
        for device in devices:
            _write_device(device, stage, cumulus_version, template)
        return
    executor = ProcessPoolExecutor(
        max_workers=workers, mp_context=multiprocessing.get_context('spawn'),
        initializer=_init_render_worker, initargs=(stage, cumulus_version, template_name))
    pending = set()
    remaining = iter(devices)
    try:
        # Bound queued models and stop feeding work as soon as any worker fails.
        for device in remaining:
            pending.add(executor.submit(_render_device_worker, device))
            if len(pending) >= workers * 2:
                break
        while pending:
            completed, pending = wait(pending, return_when=FIRST_COMPLETED)
            for future in completed:
                future.result()
            for _ in completed:
                device = next(remaining, None)
                if device is not None:
                    pending.add(executor.submit(_render_device_worker, device))
    finally:
        executor.shutdown(wait=True, cancel_futures=True)


def generate(spec, output, planes=None, device_names=None, workers=1):
    output = pathlib.Path(output).resolve()
    if output.exists() and (not output.is_dir() or any(output.iterdir())):
        raise ValueError('输出目录非空，请选择新目录：' + str(output))
    devices, links, host_links, addresses, report = build_fabric(spec, planes, device_names)
    report.update({'device_count': len(devices),
                   'exported_devices': [d['hostname'] for d in devices],
                   'exported_device_count': len(devices),
                   'review_sample': len(devices) != report['modeled_device_count'],
                   'exported_fabric_link_rows': len(links), 'exported_host_link_rows': len(host_links),
                   'command_source': 'rendered NVUE YAML; shared yaml2nvset converter'})
    workers = generation_workers(workers, len(devices))
    report['login'] = {'configured_devices': sum(d['public_parameters'].get('login_enabled', False)
                                                for d in devices),
                      'password_storage': 'salted SHA512-crypt; plaintext input is discarded'}
    report['common_nv_set'] = {'configured_devices': sum(bool(enabled_commands(d['public_parameters']))
                                                        for d in devices),
        'command_count': sum(len(enabled_commands(d['public_parameters'])) for d in devices),
        'order': 'merged after generated configuration; later assignments override earlier values',
        'outputs': 'included in NVUE YAML, nv set scripts and serialized device configuration models',
        'planning_scope': 'IP/ASN/cabling tables describe the calculated fabric; arbitrary command overrides are not replanned'}
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.spx-', dir=output.parent) as temp:
        stage = pathlib.Path(temp) / 'result'
        stage.mkdir()
        directories = ['configs', 'models', 'nv-set', 'snippets']
        for directory in directories:
            (stage / directory).mkdir()
        _write_devices(devices, stage, spec.cumulus_version, spec.target['template'], workers)
        host_vfs = [vf for d in devices for vf in d.get('host_vfs', [])]
        vf_by_endpoint = {(vf['leaf'], vf['leaf_port']): vf for vf in host_vfs}
        host_keys = ['hostname', 'su_id', 'rack_id', 'host_id', 'host_in_rack', 'device_key']
        host_inventory = [host_device(spec, su, host) for su, host in
                          sorted({(r[1], r[3]) for r in host_links})]
        mode = network_mode(spec.network_mode)
        host_unicast = mode.host_family(spec).unicast
        ipv6_underlay = spec.underlay_address_family == 'ipv6'
        tables = {
            'host-inventory.csv': (host_keys, [[h[k] for k in host_keys] for h in host_inventory]),
            'host-aggregates.csv': (
                ['plane', 'su_id', 'rail_id', 'leaf', 'tenant', 'aggregate', 'summary_only'],
                [[d['plane_id'], d['su_id'], d['rail_id'], d['hostname'], tenant.name,
                  prefix, 'enabled']
                 for d in devices if d['role'] == 'leaf' for tenant in mode.domains(spec)
                 for prefix in d['config']['vrf'][tenant.name]['router']['bgp'][
                     'address-family'][host_unicast].get('aggregate-route', {})]),
            'wiring.csv': (['plane', 'leaf', 'leaf_port', 'spine', 'spine_port',
                            'spine_id', 'spine_link_index', 'leaf_ip', 'spine_ip', 'link_speed'],
                            [row + [report['link_speed']] for row in links]),
            'host-wiring.csv': (['plane', 'su_id', 'rail_id', 'host_id', 'host', 'host_interface_label',
                                 'leaf', 'leaf_port', 'host_ip', 'leaf_ip', 'tenant', 'vni', 'link_speed',
                                 'leaf_mac', 'vf_mac'],
                                [row + [report['host_link_speed'],
                                    vf_by_endpoint.get((row[6], row[7]), {}).get('leaf_mac', ''),
                                    vf_by_endpoint.get((row[6], row[7]), {}).get('vf_mac', '')]
                                 for row in host_links]),
            'addresses.csv': (['plane', 'device', 'interface', 'purpose', 'address'], addresses),
            'inventory.csv': (['hostname', 'role', 'plane', 'leaf_id', 'spine_id', 'asn', 'loopback',
                               'management_ip', 'management_gateway'] + (['router_id'] if ipv6_underlay else []),
                               [[d['hostname'], d['role'], d['plane_id'], d.get('leaf_id'),
                                 d.get('spine_id'), d['asn'], d['loopback'],
                                 d['management']['ip'], d['management']['gateway']]
                                + ([d['router_id']] if ipv6_underlay else [])
                                for d in devices]),
        }
        if spec.mac.enabled:
            leaf_mac_rows = []
            for d in devices:
                if d['role'] != 'leaf':
                    continue
                for ordinal, port in enumerate(spec.hardware.partition('leaf')['downlinks']):
                    interface = d['config']['interface'][port]
                    leaf_mac_rows.append([d['plane_id'], d['su_id'], d['rail_id'], d['hostname'],
                        d['leaf_id'], port, ordinal + spec.mac.port_id_start,
                        interface['link']['mac-address'], next(iter(interface['link']['state']))])
            tables['leaf-downlink-macs.csv'] = (
                ['plane', 'su_id', 'rail_id', 'leaf', 'leaf_id', 'leaf_port', 'port_id', 'mac', 'state'], leaf_mac_rows)
            vf_keys = ['plane', 'su_id', 'rail_id', 'host', 'host_id', 'interface_label', 'vf_mac',
                       'leaf', 'leaf_port', 'leaf_mac', 'host_ip', 'leaf_ip']
            tables['host-vf-macs.csv'] = (vf_keys, [[vf[k] for k in vf_keys] for vf in host_vfs])
            (stage / 'host-vf-macs.yaml').write_text(yaml.safe_dump(
                {'kind': 'host-vf-mac-plan', 'host_configuration': 'planning-only',
                 'physical_pf_vf_mapping': 'pending', 'interfaces': host_vfs},
                sort_keys=False, allow_unicode=True), encoding='utf-8')
            report['mac'].update({'exported_leaf_downlink_count': len(leaf_mac_rows),
                                  'exported_host_vf_count': len(host_vfs)})
        for filename, (header, rows) in tables.items():
            with (stage / filename).open('w', encoding='utf-8-sig', newline='') as stream:
                writer = csv.writer(stream)
                writer.writerow(header)
                writer.writerows(rows)
        (stage / 'LLD.html').write_text(render_lld(spec, devices, tables, report), encoding='utf-8')
        (stage / 'input.json').write_text(json.dumps(asdict(spec), indent=2, ensure_ascii=False))
        (stage / 'report.json').write_text(json.dumps(report, indent=2, ensure_ascii=False))
        (stage / 'README.txt').write_text(
            'SN5610 / Cumulus ' + spec.cumulus_version + ' offline NVUE set-config candidates.\n'
            'Source profiles originated from Cumulus 5.17.0 VX references; target schema validation pending.\n'
            'Validate on a clean matching lab switch before deployment. No configuration was applied.\n'
            'No source credentials were copied. Login passwords, when supplied, use salted hashes.\n'
            'Management uses the configured static allocation or DHCP in the mgmt VRF.\n'
            'Profiles retain RoCE/PFC and adaptive routing settings; telemetry follows telemetry_enabled.\n'
            'Omitted telemetry does not remove existing device configuration.\n'
            'Unused child ports are down. Role-specific breakout/port groups are listed in LLD.html.\n'
            'nv-set/*.sh stages commands and imports snippets/*.yaml; no apply is executed.\n'
            'Optional common nv set commands are converted and merged into configs/*.yaml before script serialization.\n'
            'YAML and command outputs contain the same overrides; no companion command script is required.\n'
            'IP/ASN/cabling planning tables are not recalculated for arbitrary command overrides.\n'
            'Keep the relative directory layout when copying command files.\n'
            'LLD.html contains the resolved design and complete IP/ASN/wiring tables.\n'
            'Host interface names in the wiring table are logical labels, not detected server interfaces.\n')
        if output.exists():
            output.rmdir()
        stage.rename(output)
    return report
