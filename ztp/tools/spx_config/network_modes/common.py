"""Shared routing domains and address-family paths for network-mode modules.

Address allocation remains separate from routing services. New address families
must provide allocation rules before being registered here.
"""
from dataclasses import dataclass, replace
from ipaddress import IPv4Network
from itertools import islice

from ..addressing import (AddressRulesPending, FABRIC_IPV4_POOL, FABRIC_IPV6_POOL, HOST_IPV4_POOL,
                          HOST_IPV6_POOL, LOOPBACK_IPV4_POOL, LOOPBACK_IPV6_POOL, host_leaf,
                          host_leaf_ipv6, host_rail_subnet, host_rail_subnet_ipv6, leaf_spine,
                          leaf_spine_ipv6, loopback, loopback_ipv6)
from ..routing import host_aggregate_routes


@dataclass(frozen=True)
class RoutingDomain:
    name: str
    vni: object = None


@dataclass(frozen=True)
class AddressFamily:
    name: str = 'ipv4'
    unicast: str = 'ipv4-unicast'
    unreachability: str = 'ipv4-unreachability'
    host_prefix_length: int = 31
    host_pool: str = HOST_IPV4_POOL
    rail_prefix_length: int = 18
    summary_length: int = 24
    fabric_pool: str = FABRIC_IPV4_POOL
    fabric_prefix_length: int = 31
    loopback_pool: str = LOOPBACK_IPV4_POOL
    loopback_prefix_length: int = 32
    loopback_subnets: tuple = ()

    encode_host = staticmethod(host_leaf)
    encode_link = staticmethod(leaf_spine)
    encode_rail = staticmethod(host_rail_subnet)

    def host_link(self, rail_id, su_id, host_id):
        return self.encode_host(rail_id, su_id, host_id, self.host_pool)

    def fabric_link(self, spine_id, link_index):
        return self.encode_link(spine_id, link_index, self.fabric_pool)

    def rail_subnet(self, rail_id):
        return self.encode_rail(rail_id, self.host_pool)

    def aggregate_routes(self, rail_id, su_id, owners):
        return host_aggregate_routes(rail_id, su_id, owners, host_link=self.host_link,
                                     summary_length=self.summary_length)

    def loopback(self, plan, device):
        if self.loopback_subnets:
            plane = device['plane_id']
            offset = device['switch_id'] - plane * plan.switches_per_plane
            return f'{self.loopback_subnets[plane].network_address + offset}/32'
        return loopback(device['switch_id'], self.loopback_pool)


IPV4 = AddressFamily()


@dataclass(frozen=True)
class IPv6(AddressFamily):
    name: str = 'ipv6'
    unicast: str = 'ipv6-unicast'
    unreachability: str = 'ipv6-unreachability'
    host_prefix_length: int = 64
    host_pool: str = str(HOST_IPV6_POOL)
    rail_prefix_length: int = 40
    summary_length: int = 56
    fabric_pool: str = str(FABRIC_IPV6_POOL)
    fabric_prefix_length: int = 127
    loopback_pool: str = str(LOOPBACK_IPV6_POOL)
    loopback_prefix_length: int = 128

    encode_host = staticmethod(host_leaf_ipv6)
    encode_link = staticmethod(leaf_spine_ipv6)
    encode_rail = staticmethod(host_rail_subnet_ipv6)

    def loopback(self, plan, device):
        role = device['role']
        count = plan.leaves_per_plane if role == 'leaf' else plan.spine_count
        ordinal = plan.loopback_offset + device['plane_id'] * count + device[f'{role}_ordinal'] + 1
        return loopback_ipv6(role, ordinal, self.loopback_pool)


ADDRESS_FAMILIES = {'ipv4': IPV4, 'ipv6': IPv6()}


def address_family(name):
    try:
        return ADDRESS_FAMILIES[name]
    except KeyError as error:
        raise AddressRulesPending(f'{name} 地址分配和路由配置尚未实现') from error


def loopback_blocks(plan, family):
    blocks = []
    for plane in range(plan.fabric.plane_count):
        first_leaf = plan.leaf(plane, plan.su_id_start, 0)
        last_spine = plan.spine(plane, plan.spine_id_start + plan.spine_count - 1)
        if family.name == 'ipv6':
            last_leaf = plan.leaf(plane, plan.su_id_start + plan.su_count - 1,
                                  plan.rail_count - 1, plan.leaves_per_rail - 1)
            first_spine = plan.spine(plane, plan.spine_id_start)
            blocks.extend([
                dict(plane=plane, role='leaf', first=family.loopback(plan, first_leaf),
                     last=family.loopback(plan, last_leaf), device_count=plan.leaves_per_plane),
                dict(plane=plane, role='spine', first=family.loopback(plan, first_spine),
                     last=family.loopback(plan, last_spine), device_count=plan.spine_count),
            ])
        else:
            blocks.append(dict(plane=plane, first=family.loopback(plan, first_leaf), last=family.loopback(plan, last_spine),
                               device_count=plan.switches_per_plane))
            if family.loopback_subnets:
                blocks[-1]['subnet'] = str(family.loopback_subnets[plane])
    return blocks


def permit_hosts(family):
    return {'action': {'permit': {}}, 'description': 'permit_host_subnets',
            'match': {'ip-prefix-list': 'host_subnets', 'type': family.name}}


def configure_host_prefix_list(config, device, family):
    config['router']['policy'].setdefault('prefix-list', {})['host_subnets'] = {
        'type': family.name, 'rule': {'10': {'action': 'permit',
            'match': {family.rail_subnet(device['rail_id']): {
                'max-prefix-len': family.host_prefix_length}}}}}


def configure_lldp(config):
    lldp = config['system'].setdefault('lldp', {})
    lldp.setdefault('tlv', {}).setdefault('egress-policy', {})[
        'unreachable-prefix'] = {'state': 'enabled'}
    lldp['unreachable-prefix'] = {'max-limit': 100000}


class NetworkMode:
    """Hooks used after shared port/address planning, before serialization."""
    has_overlay = False

    def underlay_family(self, spec):
        family = address_family(spec.underlay_address_family)
        default_loopback = spec.size.loopback_ipv4_pool if family.name == 'ipv4' else family.loopback_pool
        pool = spec.loopback_pool or default_loopback
        if spec.loopback_plane_prefix is not None:
            subnets = IPv4Network(pool).subnets(new_prefix=spec.loopback_plane_prefix)
            return replace(family, fabric_pool=spec.fabric_address_pool or family.fabric_pool,
                           loopback_pool=pool, loopback_subnets=tuple(islice(subnets, spec.size.fabric.plane_count)))
        if spec.fabric_address_pool is not None or pool != family.loopback_pool:
            return replace(family, fabric_pool=spec.fabric_address_pool or family.fabric_pool,
                           loopback_pool=pool)
        return family

    def host_family(self, spec):
        family = address_family(spec.host_address_family)
        return replace(family, host_pool=spec.host_address_pool) if spec.host_address_pool is not None else family

    def overlay_participant(self, spec, device):
        return self.has_overlay and (device['role'] == 'leaf' or
                                     device['spine_id'] in spec.overlay_spines)

    def initialize_switch(self, spec, device):
        raise NotImplementedError

    def host_domain(self, spec, host_id):
        raise NotImplementedError

    def domains(self, spec):
        raise NotImplementedError

    def configure_leaf(self, spec, device, domain_hosts, aggregates, tenant_template):
        raise NotImplementedError
