"""User-supplied two-tier bit encoding, independent of reference IP addresses."""
from dataclasses import asdict, dataclass
from functools import lru_cache
from ipaddress import IPv4Network, IPv6Network, ip_interface, ip_network


class AddressRulesPending(ValueError):
    pass


HOST_IPV4_POOL = '172.16.0.0/16'
FABRIC_IPV4_POOL = '10.254.0.0/16'
LOOPBACK_IPV4_POOL = '10.253.128.0/18'
RA24_LOOPBACK_IPV4_POOL = '10.253.128.0/17'
HOST_IPV6_POOL = IPv6Network('fd02::/32')
FABRIC_IPV6_POOL = IPv6Network('fd03::/64')
LOOPBACK_IPV6_POOL = IPv6Network('fd01::/64')


def integer_id(name, value, low, high):
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f'{name} 必须为 {low}–{high} 的整数，收到 {value!r}')
    return value


def network(value, prefix_length):
    try:
        result = ip_network(value, strict=True)
    except ValueError as error:
        raise ValueError(f'无效或未对齐的地址池 {value!r}') from error
    if not isinstance(result, IPv4Network) or result.prefixlen != prefix_length:
        raise ValueError(f'地址池必须为 IPv4 /{prefix_length}：{value!r}')
    return result


@dataclass(frozen=True)
class P2PAddresses:
    subnet: str
    a_role: str
    a_address: str
    b_role: str
    b_address: str

    def to_dict(self):
        return asdict(self)


def pair(pool, offset, a_role, b_role, prefix_length=31):
    even = pool.network_address + offset
    odd = even + 1
    if even not in pool or odd not in pool:
        raise ValueError('P2P 地址池越界')
    a, b = f'{even}/{prefix_length}', f'{odd}/{prefix_length}'
    return P2PAddresses(a, a_role, a, b_role, b)


def host_leaf(rail_id, su_id, host_id, prefix=HOST_IPV4_POOL):
    """[rail:2][su:6].[host:7][peer:1], host even, leaf odd.

    Planes reuse the same encoding and addresses. Plane is a separate address
    scope, not part of the IP. Alternate prefixes are for explicit standalone
    calculations; TwoTierPlan always uses the user-supplied 172.16/16 pool.
    """
    integer_id('rail_id', rail_id, 0, 3)
    integer_id('su_id', su_id, 0, 63)
    integer_id('host_id', host_id, 0, 127)
    pool = network(prefix, 16)
    return pair(pool, (rail_id << 14) | (su_id << 8) | (host_id << 1), 'host', 'leaf')


def host_rail_subnet(rail_id, prefix=HOST_IPV4_POOL):
    """Two-tier Host /16 pool split by the two Rail bits into four /18s."""
    integer_id('rail_id', rail_id, 0, 3)
    pool = network(prefix, 16)
    return str(IPv4Network((int(pool.network_address) + (rail_id << 14), 18)))


@lru_cache(maxsize=128, typed=True)
def host_rail_subnet_ipv6(rail_id, prefix=HOST_IPV6_POOL):
    """RA §3.2.1: rail uses the high byte of the third hextet."""
    integer_id('rail_id', rail_id, 0, 3)
    return str(IPv6Network((int(IPv6Network(prefix).network_address) + (rail_id << 88), 40)))


def host_leaf_ipv6(rail_id, su_id, host_id, prefix=HOST_IPV6_POOL):
    """RA §3.2.1: fd02:0:[rail|0]:[SU|host]::[1|2]/64, reused across planes."""
    integer_id('su_id', su_id, 0, 63)
    integer_id('host_id', host_id, 0, 127)
    rail = IPv6Network(host_rail_subnet_ipv6(rail_id, prefix))
    subnet = IPv6Network((int(rail.network_address) + (su_id << 72) + (host_id << 64), 64))
    return P2PAddresses(str(subnet), 'host', f'{subnet.network_address + 1}/64',
                        'leaf', f'{subnet.network_address + 2}/64')


def leaf_spine(spine_id, link_index, prefix=FABRIC_IPV4_POOL, link_capacity=256):
    """Each spine owns a /23; leaf even, spine odd; explicit link ID 0..255.

    link_index's upper bit occupies the low bit of the third octet. An explicit
    smaller link_capacity limits a hardware profile without changing encoding.
    """
    integer_id('spine_id', spine_id, 0, 127)
    integer_id('link_capacity', link_capacity, 1, 256)
    integer_id('link_index', link_index, 0, link_capacity - 1)
    pool = network(prefix, 16)
    return pair(pool, (spine_id << 9) | (link_index << 1), 'leaf', 'spine')


def leaf_spine_ipv6(spine_id, link_index, prefix=FABRIC_IPV6_POOL):
    """RA §3.2.2.1: fd03::[spine-id]:[link-index|peer]/127."""
    integer_id('spine_id', spine_id, 0, 255)
    integer_id('spine_link_index', link_index, 0, 32767)
    return pair(IPv6Network(prefix), (spine_id << 16) | (link_index << 1), 'leaf', 'spine', 127)


def loopback_ipv6(role, ordinal, prefix=LOOPBACK_IPV6_POOL):
    """RA §3.2.3: each role has a separate low 16-bit sequence."""
    role_offset = {'leaf': 0x1000, 'spine': 0x2000, 'superspine': 0x3000}[role] << 16
    integer_id('loopback role ordinal', ordinal, 1, 65535)
    return f'{IPv6Network(prefix).network_address + role_offset + ordinal}/128'


def loopback(switch_id, prefix=LOOPBACK_IPV4_POOL):
    """1-based ID: 1 -> 10.253.128.1/32, in the selected RA's IPv4 pool.

    /32 addresses may use .255 and .0 octets. Only pool offset zero is reserved.
    """
    pool = IPv4Network(prefix)
    integer_id('switch_id', switch_id, 1, pool.num_addresses - 1)
    return str(pool.network_address + switch_id) + '/32'


def normalize_loopback(value, family, device_key):
    version = 4 if family == 'ipv4' else 6
    prefix_length = 32 if version == 4 else 128
    message = f'{device_key}：loopback 必须为 IPv{version} 单播主机地址（/{prefix_length}）'
    if not isinstance(value, str) or '%' in value:
        raise ValueError(message)
    try:
        interface = ip_interface(value.strip())
    except ValueError as error:
        raise ValueError(message) from error
    address = interface.ip
    if address.version != version or interface.network.prefixlen != prefix_length or not is_unicast(address):
        raise ValueError(message)
    return str(interface)


def is_unicast(address):
    return not (address.is_unspecified or address.is_loopback or address.is_multicast or
                address.is_link_local or address.is_reserved or getattr(address, 'ipv4_mapped', None))


def normalize_address_pool(value, field, default, *, fixed_prefix=True):
    expected = ip_network(default)
    prefix = f' /{expected.prefixlen}' if fixed_prefix else ''
    message = f'{field} 必须为对齐的 IPv{expected.version}{prefix} 单播网段'
    if not isinstance(value, str) or '/' not in value or '%' in value:
        raise ValueError(message)
    try:
        pool = ip_network(value.strip())
    except ValueError as error:
        raise ValueError(message) from error
    if (pool.version != expected.version or (fixed_prefix and pool.prefixlen != expected.prefixlen) or
            not is_unicast(pool.network_address) or not is_unicast(pool.broadcast_address)):
        raise ValueError(message)
    return str(pool)


def ordered_loopbacks(leaf_order, spine_order):
    """All leaves, then all spines, in explicitly approved order (never sorted).

    Changing the order or leaf count can renumber spines. Persistent numbering
    and reservations require a separate user policy before fabric generation.
    """
    names = list(leaf_order) + list(spine_order)
    if any(not isinstance(name, str) or not name.strip() for name in names):
        raise ValueError('Loopback 编号清单需要非空设备名')
    if len(set(names)) != len(names):
        raise ValueError('Loopback 编号清单存在重复设备')
    if len(names) > 16383:
        raise ValueError('Loopback /18 地址池越界，最多 16383 台设备')
    return {name: loopback(index) for index, name in enumerate(names, 1)}


def allocate(device, rules=None):
    """Legacy entry point; full generation now uses a validated GenerationSpec."""
    raise AddressRulesPending(
        '请使用 generate(GenerationSpec, output) 或 spx generate，提供规模和 Host 数；'
        'three-tier 地址规则仍待提供。'
    )

