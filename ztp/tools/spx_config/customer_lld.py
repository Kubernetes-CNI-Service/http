"""Customer-facing LLD projected from immutable generation results.

Only explicitly selected design fields are exported; input settings and roundtrip
metadata are never copied into this workbook.
"""
import json
from pathlib import Path

from .excel_writer import write_workbook
from .lld import device_details
from .lld_workbook import (CLUSTER_SWITCH_ID_COLUMN, GPU_P2P, HOST_HEADERS, LEAF_SPINE_ID_COLUMN, SWITCH_P2P,
                           _csv_records, _gpu_p2p, _hosts, _macs, _switch_p2p)
from .management import management_details
from .network_modes import network_mode
from .yaml_input import parse_yaml


CUSTOMER_LAYOUT_VERSION = 5
CUSTOMER_FILENAME = f'LLD-customer-v{CUSTOMER_LAYOUT_VERSION}.xlsx'


def customer_workbook_data(directory, job):
    directory = Path(directory)
    result = directory / 'result'
    spec = parse_yaml((directory / 'fabric-input.yaml').read_text())
    mode = network_mode(spec.network_mode)
    underlay = mode.underlay_family(spec)
    host = mode.host_family(spec)
    ipv6_underlay = underlay.name == 'ipv6'
    report = json.loads((result / 'report.json').read_text())
    switches = []
    for row in _csv_records(result, 'inventory.csv'):
        device = json.loads((result / 'models' / (row['hostname'] + '.json')).read_text())
        details = device_details(device)
        management = management_details(device['config'])
        switches.append([device['hostname'], device['role'].title(), device['plane_id'],
            device.get('su_id'), details['rail_id'], details['device_id'], details['switch_id'],
            device['loopback'], device['asn'], 'Enabled' if details['vtep_enabled'] else 'Disabled',
            management['ip'] or 'DHCP', management['gateway'] or None])
        if ipv6_underlay:
            switches[-1].append(row['router_id'])
    hosts = _hosts(result, spec, HOST_HEADERS[:-1] + ['global_rack_id'])
    host_links = list(_csv_records(result, 'host-wiring.csv'))
    tenants = [[tenant.name, tenant.vni, 'Yes' if tenant.default else 'No',
                len({(r['su_id'], r['host_id']) for r in host_links if r['tenant'] == tenant.name})]
               for tenant in spec.tenants]
    # Spare ports are not part of the delivered Host connectivity plan.
    macs = [[*row[:7], row[8]] for row in _macs(result) if row[6]]
    scope = job['summary']['scope']
    scope_text = {'all': 'Full cluster', 'plane': 'Single plane', 'sample': 'Review sample'}[scope]
    if scope != 'all':
        scope_text += f' / Plane {job["summary"]["plane"]}'
    low, high = spec.hosts_per_leaf_range
    fabric = spec.size
    host_family = spec.host_address_family.replace('ipv', 'IPv')
    summary = [
        ['Cluster', job.get('cluster_name') or 'Unassigned cluster'],
        ['Design version', job.get('cluster_revision')],
        ['Document scope', scope_text],
        ['Topology', 'Two-tier / ' + ('L3EVPN' if spec.network_mode == 'l3evpn' else 'Pure L3')],
        ['RA / GPU / Switch / Cumulus', f'{spec.ra_version} / {spec.platform} / {spec.switch_model} / {spec.cumulus_version}'],
        ['Underlay / Overlay / Host', ' / '.join(x.upper() for x in (
            spec.underlay_address_family, spec.overlay_address_family if spec.network_mode == 'l3evpn' else 'N/A', spec.host_address_family))],
        ['Planes', fabric.fabric.plane_count],
        ['SUs per plane', fabric.su_count_per_plane],
        ['Leaf switches per plane', fabric.leaf_count_per_plane],
        ['Spine switches per plane', fabric.spine_count_per_plane],
        ['Rails per SU', fabric.rail_count_per_su],
        ['GPU nodes per SU', spec.hosts_per_su],
        ['GPU nodes per rack', spec.hosts_per_rack],
        ['GPU nodes per leaf', low if low == high else f'{low}–{high}'],
        ['Cluster switches', job['summary']['total_devices']],
        ['Cluster GPU nodes', fabric.su_count_per_plane * spec.hosts_per_su],
        ['Switches in this document', len(switches)],
        ['GPU nodes in this document', len(hosts)],
        ['Host breakout / link speed', f'{report["host_breakout"]}x / {report["host_link_speed"]}'],
        ['Fabric breakout / link speed', f'{report["fabric_breakout"]}x / {report["link_speed"]}'],
        [f'Host–Leaf {host_family} pool', f'{host.host_pool} / links /{host.host_prefix_length}'],
        ['Leaf–Spine IPv6 pool' if ipv6_underlay else 'Leaf–Spine IPv4 pool',
         f'{underlay.fabric_pool} / links /{underlay.fabric_prefix_length}'],
        ['Loopback pool' if ipv6_underlay else 'Loopback / VTEP pool',
         f'{underlay.loopback_pool} / addresses /{underlay.loopback_prefix_length}'],
        ['Leaf ASN', '4200000000 + Leaf ID'],
        ['Spine ASN', 4201000000],
        ['Overlay spine IDs', ', '.join(map(str, report['overlay_spines'])) or 'N/A'],
    ]
    summary.extend([f'Plane {plane} loopback subnet', str(subnet)]
                   for plane, subnet in enumerate(underlay.loopback_subnets))
    if spec.management_subnet:
        summary.append(['Management subnet / gateway', f'{spec.management_subnet} / {spec.management_gateway}'])
    cable = {'unconfirmed':'To be confirmed','within_100m':'Up to 100 m','over_100m':'Over 100 m'}
    summary.append(['Inter-switch cable length', cable[spec.interconnect_cable_length_status]])
    context = (job.get('cluster_name') or 'Unassigned cluster')
    if job.get('cluster_revision') is not None:
        context += f' / Design v{job["cluster_revision"]}'
    if scope != 'all':
        context += ' / ' + scope_text
    switch_ip_width = 43 if ipv6_underlay else 24
    gpu_ip_width = 43 if host.name == 'ipv6' else 24
    definitions = [
        ('Summary', 'Spectrum-X Low-Level Design', ['Item','Design'], summary, [34,88]),
        ('Switches', 'Switch Inventory',
         ['Hostname','Role','Plane','SU ID','Rail ID',LEAF_SPINE_ID_COLUMN,CLUSTER_SWITCH_ID_COLUMN,
          'Loopback','ASN','VTEP','Management IP','Gateway']
         + (['BGP Router ID'] if ipv6_underlay else []),
         switches, [40,14,9,9,9,22,25,24,18,14,24,20] + ([22] if ipv6_underlay else [])),
        ('GPU Nodes', 'GPU Node Inventory',
         ['Hostname','SU ID','Rack ID','Host ID','Host in Rack','Global Rack ID'],
         hosts, [44,12,12,12,18,19]),
        ('Tenants', 'Tenant Plan', ['VRF','VNI','Default','GPU Nodes'], tenants, [30,16,16,18]),
        (SWITCH_P2P, 'Switch-to-Switch Address and Cabling',
         ['Plane','Leaf','Leaf Port','Leaf IP','Spine','Spine Port','Spine IP','VRF'],
         _switch_p2p(result), [9,40,16,switch_ip_width,40,18,switch_ip_width,22]),
        (GPU_P2P, 'Leaf-to-GPU Address and Cabling',
         ['Plane','Leaf','Leaf Port','Leaf IP','GPU Node','GPU Interface','GPU IP','VRF'],
         _gpu_p2p(host_links), [9,40,16,gpu_ip_width,40,22,gpu_ip_width,22]),
        ('MAC', 'Leaf and Host VF MAC Plan',
         ['Plane','SU ID','Rail ID','Leaf','Leaf Port','Leaf MAC','GPU Node','VF MAC'],
         macs, [9,9,9,40,16,24,40,24]),
    ]
    if spec.network_mode == 'pure_l3':
        definitions[3] = ('Tenants', 'Routing Domain', ['VRF','VNI','Default','GPU Nodes'],
                          [['default', None, 'Yes', len(hosts)]], [30,16,16,18])
    return dict(presentation=True, choices={}, sheets=[dict(name=name, title=title,
        note=context, headers=headers, rows=rows, widths=widths,
        centered_columns=['Role','Plane','SU ID','Rail ID','Rack ID','Host ID','Host in Rack','Global Rack ID',
                          LEAF_SPINE_ID_COLUMN,CLUSTER_SWITCH_ID_COLUMN,'ASN','VNI','VTEP','Default'])
        for name,title,headers,rows,widths in definitions])


def export_customer_workbook(directory, job):
    output = Path(directory) / 'result' / CUSTOMER_FILENAME
    write_workbook(customer_workbook_data(directory, job), output)
    return output
