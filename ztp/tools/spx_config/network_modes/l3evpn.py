"""RA L3EVPN services, isolated from physical ports and address allocation."""
import copy

from .common import NetworkMode, configure_host_prefix_list, configure_lldp, permit_hosts


class L3EVPN(NetworkMode):
    name = 'l3evpn'
    label = 'L3EVPN'
    has_overlay = True

    def domains(self, spec):
        return spec.tenants

    def host_domain(self, spec, host_id):
        return spec.tenant_for_host(host_id)

    def initialize_switch(self, spec, device):
        cfg = device['config']
        bgp = cfg['vrf']['default']['router']['bgp']
        overlay_enabled = device['overlay_participant']
        if not overlay_enabled:
            bgp['peer-group'].pop('overlay', None)
            bgp['address-family'].pop('l2vpn-evpn', None)
            cfg['vrf']['default'].pop('evpn', None)
        else:
            bgp['peer-group']['overlay']['multihop-ttl'] = 2
            cfg['evpn'] = {'state': 'enabled'}
            cfg['vrf']['default'].pop('evpn', None)
        if device['role'] == 'leaf':
            cfg['evpn'] = {'state': 'enabled'}
            cfg['nve'] = {'vxlan': {'arp-nd-suppress': 'enabled',
                'decapsulation': {'dscp': {'action': 'preserve'}},
                'encapsulation': {'dscp': {'action': 'copy'}},
                'source': {'address': device['loopback'].split('/')[0]}, 'state': 'enabled'}}
        if device['role'] == 'leaf' and device['public_parameters']['bgp_lldp_enabled']:
            configure_lldp(cfg)

    def configure_leaf(self, spec, device, domain_hosts, aggregates, tenant_template):
        cfg = device['config']
        family = self.host_family(spec)
        if any(domain_hosts.values()):
            configure_host_prefix_list(cfg, device, family)
            cfg['router']['policy']['route-map']['host_subnets'] = {
                'rule': {'10': permit_hosts(family)}}
        for tenant in spec.tenants:
            data = copy.deepcopy(tenant_template)
            data['evpn']['vni'] = {str(tenant.vni): {}}
            tenant_bgp = data['router']['bgp']
            tenant_bgp['advertisement-delay'] = {'time': 30}
            families = tenant_bgp['address-family']
            if family.unicast != 'ipv4-unicast':
                families[family.unicast] = families.pop('ipv4-unicast')
            tenant_af = families[family.unicast]
            tenant_af['multipaths'] = {'ebgp': device['public_parameters']['tenant_bgp_multipaths']}
            tenant_af['redistribute']['connected']['route-map'] = 'host_subnets'
            if device['public_parameters']['bgp_lldp_enabled']:
                tenant_bgp['address-family'][family.unreachability] = {
                    'state': 'enabled', 'export-lldp': {'state': 'enabled'}}
                tenant_bgp['address-family']['l2vpn-evpn']['advertise'] = {
                    family.unreachability: {'state': 'enabled'}}
            tenant_bgp['rd'] = device['loopback'].split('/')[0] + ':' + str(tenant.vni)
            if not domain_hosts[tenant.name]:
                tenant_bgp['address-family'][family.unicast].pop('redistribute', None)
            else:
                prefixes = aggregates[(device['leaf_in_rail'], tenant.name)]
                tenant_bgp['address-family'][family.unicast]['aggregate-route'] = {
                    prefix: {'summary-only': 'enabled'} for prefix in prefixes}
                if device['public_parameters']['bgp_lldp_enabled']:
                    tenant_bgp['address-family'][family.unreachability]['advertise-unreach'] = {
                        'interfaces-match': {prefix: {} for prefix in prefixes}}
            cfg['vrf'][tenant.name] = data
