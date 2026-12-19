"""Self-contained, printable LLD built from the same resolved configuration models."""
import hashlib
import json
from dataclasses import asdict

from jinja2 import Environment, PackageLoader, StrictUndefined
from .management import management_details
from .network_modes import network_mode


def device_details(device):
    vxlan = device['config'].get('nve', {}).get('vxlan', {})
    return dict(switch_id=device.get('switch_id'),
                device_id=device.get('leaf_id', device.get('spine_id')),
                rail_id=device.get('rail_id'),
                vtep_enabled=vxlan.get('state') == 'enabled',
                vtep_address=vxlan.get('source', {}).get('address'))


def render_lld(spec, devices, tables, report):
    env = Environment(loader=PackageLoader('spx_config', 'templates'),
                      undefined=StrictUndefined, autoescape=True)
    inventory = []
    overlay = []
    common = []
    tenant_routing = []
    mode = network_mode(spec.network_mode)
    host_family = mode.host_family(spec)
    underlay_family = mode.underlay_family(spec)
    for d in devices:
        cfg = d['config']
        details = device_details(d)
        management = management_details(cfg)
        inventory.append([d['hostname'], d['role'], d['plane_id'], d.get('su_id', '—'),
                          d.get('rail_id', '—'), d.get('leaf_in_rail', '—'),
                          d.get('leaf_id', d.get('spine_id')), d['asn'], d['loopback'],
                          details['vtep_address'] if details['vtep_enabled'] else '—',
                          '是' if d['overlay_participant'] else '否',
                          'eth0 / ' + (management['ip'] or 'DHCP') + ' / mgmt',
                          details['switch_id'], 'enabled' if details['vtep_enabled'] else 'disabled',
                          management['gateway'] or '—'])
        if underlay_family.name == 'ipv6':
            inventory[-1].append(d['router_id'])
        bgp = cfg['vrf']['default']['router']['bgp']
        for address, neighbor in bgp['neighbor'].items():
            if neighbor['peer-group'] == 'overlay':
                overlay.append([d['plane_id'], d['hostname'], d['loopback'].split('/')[0],
                                address, neighbor['description'], 'external', 'lo',
                                bgp['peer-group']['overlay']['multihop-ttl']])
        common.append([d['hostname'], d['role'],
                       cfg['interface']['swp1s0']['link'].get('mtu', '9216（系统默认，未显式设置）'),
                       ', '.join(cfg['system']['ntp']['server']),
                       cfg['qos']['roce']['state'],
                       bgp['peer-group'].get('overlay', {}).get('multihop-ttl', '—'),
                       bgp['address-family'][underlay_family.unicast]['multipaths']['ebgp']])
        if d['role'] == 'leaf':
            for tenant in mode.domains(spec):
                tenant_bgp = cfg['vrf'][tenant.name]['router']['bgp']
                tenant_af = tenant_bgp['address-family']
                tenant_routing.append([d['hostname'], tenant.name,
                    tenant_af[host_family.unicast]['multipaths']['ebgp'],
                    tenant_bgp['advertisement-delay']['time'],
                    tenant_af.get(host_family.unreachability, {}).get('state', 'disabled'),
                    ', '.join(tenant_af.get(host_family.unreachability, {}).get(
                        'advertise-unreach', {}).get('interfaces-match', {})) or '—'])
    source = json.dumps(asdict(spec), sort_keys=True, ensure_ascii=False)
    return env.get_template('lld.html.j2').render(
        spec=spec, plan=spec.size.to_plan(), report=report, inventory=inventory,
        overlay=overlay, common=common, tenant_routing=tenant_routing, tables=tables,
        host_family=host_family, underlay_family=underlay_family,
        input_hash=hashlib.sha256(source.encode()).hexdigest())
