"""RA 2.3.2 Pure L3: default VRF, DC PIC and underlay unreachability."""
import copy

from .common import (NetworkMode, RoutingDomain, configure_host_prefix_list,
                     configure_lldp, permit_hosts)


class PureL3(NetworkMode):
    name = 'pure_l3'
    label = 'Pure L3'

    def domains(self, spec):
        return (RoutingDomain('default'),)

    def host_domain(self, spec, host_id):
        return self.domains(spec)[0]

    def initialize_switch(self, spec, device):
        cfg = device['config']
        family = self.underlay_family(spec)
        cfg.pop('evpn', None)
        cfg.pop('nve', None)
        cfg['vrf']['default'].pop('evpn', None)
        bgp = cfg['vrf']['default']['router']['bgp']
        bgp['peer-group'].pop('overlay', None)
        bgp['address-family'].pop('l2vpn-evpn', None)
        cfg['router']['bfd'].get('profile', {}).pop('overlay', None)

        # RA 4.4.3: each switch groups remote prefixes by their origin; only
        # Leafs originate the anchor. Empty objects are NVUE presence leaves.
        af = bgp['address-family'][family.unicast]
        af['nhg-per-origin'] = {}
        if device['role'] == 'leaf':
            af['advertise-origin'] = {}
            bgp['advertisement-delay'] = {'time': 30}
        else:
            cfg['router']['bgp']['convergence-wait'] = {
                'establish-wait-time': 15, 'time': 30}

        # RA 4.4.4.1: all underlay peers carry SAFI_UNREACH, including spines.
        if device['public_parameters']['bgp_lldp_enabled']:
            bgp['address-family'][family.unreachability] = {'state': 'enabled'}
            for group in bgp['peer-group'].values():
                group.setdefault('address-family', {})[family.unreachability] = {
                    'state': 'enabled'}
            if device['role'] == 'leaf':
                configure_lldp(cfg)
                bgp['address-family'][family.unreachability].update({
                    'advertise-origin': {}, 'export-lldp': {'state': 'enabled'}})

    def configure_leaf(self, spec, device, domain_hosts, aggregates, tenant_template):
        cfg = device['config']
        family = self.host_family(spec)
        configure_host_prefix_list(cfg, device, family)
        maps = cfg['router']['policy']['route-map']
        loopback_rule = copy.deepcopy(maps.pop('lo_to_bgp')['rule']['10'])
        maps['host_subnets_and_lo'] = {'rule': {
            '10': permit_hosts(family), '20': loopback_rule}}
        bgp = cfg['vrf']['default']['router']['bgp']
        af = bgp['address-family'][family.unicast]
        af['redistribute']['connected']['route-map'] = 'host_subnets_and_lo'
        prefixes = aggregates.get((device['leaf_in_rail'], 'default'), [])
        if prefixes:
            af['aggregate-route'] = {prefix: {'summary-only': 'enabled'} for prefix in prefixes}
            if device['public_parameters']['bgp_lldp_enabled']:
                bgp['address-family'][family.unreachability]['advertise-unreach'] = {
                    'interfaces-match': {prefix: {} for prefix in prefixes}}
