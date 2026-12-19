"""User-defined ASN and Overlay rules for two- and three-tier architectures."""
from ipaddress import ip_network

from .addressing import host_leaf, integer_id

LEAF_ID_MAX = 999999  # Keep Leaf ASNs below the reserved Spine block 4201000000.


def host_aggregate_routes(rail_id, su_id, owners, *, host_link=host_leaf, summary_length=24):
    """Disjoint SU/Rail CIDRs, each covering only one active Leaf/Tenant owner.

    Vacant addresses may be included, but an aggregate never crosses the
    SU/Rail boundary or includes another active owner's Host subnet.
    """
    for host in owners:
        integer_id('aggregate host_id', host, 0, 127)
    host_subnet = ip_network(host_link(rail_id, su_id, 0).subnet)
    root = host_subnet.supernet(new_prefix=summary_length)
    result = {}

    def visit(network, first, count):
        active = {owner for host, owner in owners.items() if first <= host < first + count}
        if not active:
            return
        if len(active) == 1:
            result.setdefault(next(iter(active)), []).append(str(network))
            return
        lower, upper = network.subnets()
        visit(lower, first, count // 2)
        visit(upper, first + count // 2, count // 2)

    visit(root, 0, 1 << (host_subnet.prefixlen - root.prefixlen))
    return result


def underlay_peer_group(topology, local_role, neighbor_role):
    """Role mapping explicitly supplied by the user's reference table."""
    groups = {
        ('two-tier', 'leaf', 'spine'): 'underlay_spine',
        ('three-tier', 'leaf', 'spine'): 'underlay_spine',
        ('two-tier', 'spine', 'leaf'): 'underlay_leaf',
        ('three-tier', 'spine', 'leaf'): 'underlay_leaf',
        ('three-tier', 'spine', 'superspine'): 'underlay_ssp',
        ('three-tier', 'superspine', 'spine'): 'underlay_spine',
    }
    try:
        return groups[(topology, local_role, neighbor_role)]
    except KeyError as error:
        raise ValueError('尚未定义的 Underlay peer-group 角色关系：' +
                         repr((topology, local_role, neighbor_role))) from error


def apply_underlay_policy(config, topology, role, router_id, asn, *, family='ipv4'):
    """Build numbered underlay policy for the active unicast address family."""
    neighbors = {('two-tier', 'leaf'): ('spine',),
                 ('two-tier', 'spine'): ('leaf',),
                 ('three-tier', 'leaf'): ('spine',),
                 ('three-tier', 'spine'): ('leaf', 'superspine'),
                 ('three-tier', 'superspine'): ('spine',)}
    try:
        peer_roles = neighbors[(topology, role)]
    except KeyError as error:
        raise ValueError('尚未定义的 Underlay 设备角色') from error
    router = config.setdefault('router', {})
    router['bgp'] = {'state': 'enabled', 'router-id': router_id,
                     'autonomous-system': asn, 'graceful-restart': {
                         'mode': 'full', 'restart-time': 180,
                         'path-selection-deferral-time': 180, 'stale-routes-time': 180}}
    bfd = router.setdefault('bfd', {})
    bfd['state'] = 'enabled'
    bfd.setdefault('profile', {})['default'] = {
        'detect-multiplier': 3, 'min-rx-interval': 300, 'min-tx-interval': 300}
    route_maps = router.setdefault('policy', {}).setdefault('route-map', {})
    route_maps['lo_to_bgp'] = {
        'rule': {'10': {'action': {'permit': {}}, 'description': 'permit_lo_ip',
                        'match': {'interface': 'lo', 'type': family}}}}
    bgp = config.setdefault('vrf', {}).setdefault('default', {}).setdefault(
        'router', {}).setdefault('bgp', {})
    bgp['state'] = 'enabled'
    unicast = f'{family}-unicast'
    families = bgp.setdefault('address-family', {})
    if family == 'ipv6':
        families['ipv4-unicast'] = {'state': 'disabled'}
        route_maps['set_ipv6_gua'] = {'rule': {'10': {'action': {'permit': {}},
            'description': 'enable_set_ipv6_gua', 'set': {'ipv6-nexthop-prefer-global': 'enabled'}}}}
    families[unicast] = {
        'state': 'enabled', 'multipaths': {'ebgp': 128},
        'redistribute': {'connected': {'state': 'enabled', 'route-map': 'lo_to_bgp'}}}
    bgp.setdefault('path-selection', {}).setdefault('multipath', {})['aspath-ignore'] = 'enabled'
    groups = bgp.setdefault('peer-group', {})
    active_groups = {underlay_peer_group(topology, role, peer) for peer in peer_roles}
    for name in list(groups):
        if name.startswith('underlay_') and name not in active_groups:
            del groups[name]
    for name in active_groups:
        group = groups.setdefault(name, {})
        group.update({'remote-as': 'external',
                      'description': 'underlay_switch_interconnect_to_' + name.removeprefix('underlay_'),
                      'bfd': {'profile': 'default'}})
        group_families = group.setdefault('address-family', {})
        if family == 'ipv6':
            group_families[unicast] = group_families.get('ipv4-unicast', {})
            group_families['ipv4-unicast'] = {'state': 'disabled'}
            group_families[unicast].setdefault('policy', {})['inbound'] = {'route-map': 'set_ipv6_gua'}
        group_families.setdefault(unicast, {})['state'] = 'enabled'
    if role == 'leaf':
        # L3EVPN advertisement delay belongs to each Tenant VRF.
        bgp.pop('advertisement-delay', None)
        config.setdefault('system', {}).setdefault('forwarding', {})['resource-mode'] = 'half'


def apply_ra24_routing(config, *, evpn):
    """Apply RA 2.4 convergence and policing after all neighbors are planned."""
    router = config['router']
    restart, stale = (240, 600) if evpn else (180, 360)
    router['bgp']['graceful-restart'] = {
        'mode': 'full', 'restart-time': restart, 'stale-routes-time': stale}
    router['bfd']['offload-mode'] = 'kernel'
    router['bfd']['profile']['default'].update({'min-rx-interval': 100, 'min-tx-interval': 100})
    neighbors = config['vrf']['default']['router']['bgp']['neighbor']
    config['system']['control-plane'].setdefault('policer', {})['bfd'] = {'rate': len(neighbors) * 40}
    forwarding = config['system'].get('forwarding', {})
    forwarding.pop('resource-mode', None)
    if not forwarding:
        config['system'].pop('forwarding', None)


def leaf_asn(leaf_id):
    integer_id('leaf_id', leaf_id, 0, LEAF_ID_MAX)
    return 4200000000 + leaf_id


def spine_asn(topology, pod_id=None, rail_id=None):
    if topology == 'two-tier':
        return 4201000000
    if topology != 'three-tier':
        raise ValueError('未知 topology')
    integer_id('pod_id', pod_id, 0, 31)
    integer_id('rail_id', rail_id, 0, 7)
    return 4201000000 + pod_id * 10 + rail_id


def superspine_asn():
    return 4202000000


def overlay_ttl(topology):
    if topology not in ('two-tier', 'three-tier'):
        raise ValueError('未知 topology')
    return 2 if topology == 'two-tier' else 3


def select_superspines(groups, per_group=1):
    """Explicitly ordered groups; choose 2 if there is only one SSP Group."""
    integer_id('per_group', per_group, 1, 2)
    if not groups:
        raise ValueError('至少需要一个 SSP Group')
    count = 2 if len(groups) == 1 else per_group
    selected = []
    for group in groups:
        if len(group) < count:
            raise ValueError('SSP Group 中设备数量不足以满足 Overlay 选择规则')
        selected.extend(group[:count])
    if len(set(selected)) != len(selected):
        raise ValueError('SSP Group 选择的设备重复')
    return selected
