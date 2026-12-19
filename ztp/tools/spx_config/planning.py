"""Two-tier device IDs repeat across Planes; Loopbacks are cluster-unique."""
from dataclasses import dataclass

from ipaddress import IPv4Network

from .addressing import LOOPBACK_IPV4_POOL, host_leaf, integer_id, leaf_spine, loopback
from .models import FabricSpec
from .naming import leaf_hostname, spine_hostname
from .routing import LEAF_ID_MAX, leaf_asn, spine_asn


def leaf_id(su_id, rail_id, leaf_in_rail=0, rail_count=4, leaves_per_rail=1):
    integer_id('su_id', su_id, 0, 63)
    integer_id('rail_count', rail_count, 1, 4)
    integer_id('leaves_per_rail', leaves_per_rail, 1, 256)
    integer_id('rail_id', rail_id, 0, rail_count - 1)
    integer_id('leaf_in_rail', leaf_in_rail, 0, leaves_per_rail - 1)
    return (su_id * rail_count + rail_id) * leaves_per_rail + leaf_in_rail


def host_ids_for_leaf(host_count, leaf_index, leaves_per_rail):
    integer_id('host_count', host_count, 1, 128)
    integer_id('leaves_per_rail', leaves_per_rail, 1, 256)
    integer_id('leaf_index', leaf_index, 0, leaves_per_rail - 1)
    quotient, remainder = divmod(host_count, leaves_per_rail)
    start = leaf_index * quotient + min(leaf_index, remainder)
    width = quotient + (leaf_index < remainder)
    return range(start, start + width)


@dataclass(frozen=True)
class TwoTierPlan:
    fabric: FabricSpec
    su_count: int
    spine_count: int
    rail_count: int = 4
    leaves_per_rail: int = 1
    leaf_id_start: int = 0
    spine_id_start: int = 0
    su_id_start: int = 0
    loopback_offset: int = 0
    loopback_ipv4_pool: str = LOOPBACK_IPV4_POOL

    def __post_init__(self):
        self.fabric.require_address_rules()
        integer_id('su_count', self.su_count, 1, 64)
        integer_id('spine_count', self.spine_count, 1, 128)
        integer_id('rail_count', self.rail_count, 1, 4)
        integer_id('leaves_per_rail', self.leaves_per_rail, 1, 256)
        integer_id('leaf_id_start', self.leaf_id_start, 0, LEAF_ID_MAX)
        integer_id('spine_id_start', self.spine_id_start, 0, 127)
        integer_id('su_id_start', self.su_id_start, 0, 63)
        loopback_network = IPv4Network(self.loopback_ipv4_pool)
        integer_id('loopback_offset', self.loopback_offset, 0, loopback_network.num_addresses - 2)
        if self.su_id_start + self.su_count - 1 > 63:
            raise ValueError('SU 结束 ID 超过 63')
        if self.loopback_offset + self.fabric.plane_count * self.switches_per_plane >= loopback_network.num_addresses:
            raise ValueError(f'Loopback 偏移与设备数量之和超出 /{loopback_network.prefixlen} 地址池')
        if self.leaf_id_start + self.leaves_per_plane - 1 > LEAF_ID_MAX:
            raise ValueError('Leaf 结束 ID 超出 Leaf ASN 范围')
        if self.spine_id_start + self.spine_count - 1 > 127:
            raise ValueError('Spine 结束 ID 超过 127')
        if self.leaves_per_plane > 256:
            raise ValueError('每台 Spine 最多 256 条 /31 下联；全互联时每 Plane 最多 256 台 Leaf')

    @property
    def leaves_per_plane(self):
        return self.su_count * self.rail_count * self.leaves_per_rail

    @property
    def switches_per_plane(self):
        return self.leaves_per_plane + self.spine_count

    def leaf(self, plane_id, su_id, rail_id, leaf_in_rail=0):
        self.fabric.validate_plane(plane_id)
        integer_id('su_id', su_id, self.su_id_start, self.su_id_start + self.su_count - 1)
        ordinal = leaf_id(su_id - self.su_id_start, rail_id, leaf_in_rail,
                          self.rail_count, self.leaves_per_rail)
        identity = self.leaf_id_start + ordinal
        switch_id = self.loopback_offset + plane_id * self.switches_per_plane + ordinal + 1
        return {'role': 'leaf', 'plane_id': plane_id, 'su_id': su_id, 'rail_id': rail_id,
                'leaf_in_rail': leaf_in_rail,
                'hostname': leaf_hostname(plane_id, su_id, rail_id, leaf_in_rail),
                'leaf_id': identity, 'leaf_ordinal': ordinal, 'switch_id': switch_id,
                'asn': leaf_asn(identity),
                'loopback': loopback(switch_id, self.loopback_ipv4_pool),
                'address_scope': f'plane:{plane_id}'}

    def spine(self, plane_id, spine_id):
        self.fabric.validate_plane(plane_id)
        integer_id('spine_id', spine_id, self.spine_id_start,
                   self.spine_id_start + self.spine_count - 1)
        ordinal = spine_id - self.spine_id_start
        switch_id = self.loopback_offset + plane_id * self.switches_per_plane + self.leaves_per_plane + ordinal + 1
        return {'role': 'spine', 'plane_id': plane_id, 'spine_id': spine_id,
                'hostname': spine_hostname(plane_id, spine_id),
                'spine_ordinal': ordinal,
                'switch_id': switch_id, 'loopback': loopback(switch_id, self.loopback_ipv4_pool),
                'asn': spine_asn('two-tier'),
                'address_scope': f'plane:{plane_id}'}

    def host_link(self, plane_id, su_id, rail_id, host_id, leaf_in_rail=0, hosts_per_su=None):
        self.leaf(plane_id, su_id, rail_id, leaf_in_rail)
        if self.leaves_per_rail != 1:
            if hosts_per_su is None:
                raise ValueError('同 Rail 多 Leaf 时需要 hosts_per_su 才能确定 Host 分配')
            if host_id not in host_ids_for_leaf(hosts_per_su, leaf_in_rail, self.leaves_per_rail):
                raise ValueError('Host ID 不属于该 Leaf 的分配范围')
        return host_leaf(rail_id, su_id, host_id)

    def fabric_link(self, plane_id, spine_id, link_index):
        self.spine(plane_id, spine_id)
        return leaf_spine(spine_id, link_index)

    def device_plan(self):
        devices = []
        for plane in range(self.fabric.plane_count):
            devices.extend(self.leaf(plane, su, rail, index)
                           for su in range(self.su_id_start, self.su_id_start + self.su_count)
                           for rail in range(self.rail_count)
                           for index in range(self.leaves_per_rail))
            devices.extend(self.spine(plane, self.spine_id_start + index)
                           for index in range(self.spine_count))
        return {'topology': self.fabric.topology, 'plane_count': self.fabric.plane_count,
                'su_count': self.su_count, 'spine_count_per_plane': self.spine_count,
                'rail_count_per_su': self.rail_count,
                'leaves_per_rail': self.leaves_per_rail,
                'leaf_count_per_plane': self.leaves_per_plane,
                'leaf_id_start': self.leaf_id_start, 'spine_id_start': self.spine_id_start,
                'su_id_start': self.su_id_start, 'loopback_offset': self.loopback_offset,
                'address_scope': 'independent-plane',
                'address_reuse_between_planes': True,
                'loopback_address_reuse_between_planes': False,
                'loopback_scope': 'cluster-unique',
                'device_count': len(devices), 'devices': devices,
                'next_step': 'generate: hosts_per_su, breakout, links_per_pair and Tenant settings'}
