"""Planes reuse Host/P2P addresses and IDs; Loopbacks are cluster-unique."""
from dataclasses import dataclass
from ipaddress import IPv4Network

from .addressing import AddressRulesPending, LOOPBACK_IPV4_POOL, integer_id
from .routing import LEAF_ID_MAX


@dataclass(frozen=True)
class FabricSpec:
    topology: str
    plane_count: int

    def __post_init__(self):
        if self.topology not in ('two-tier', 'three-tier'):
            raise ValueError('topology 必须为 two-tier 或 three-tier')
        if type(self.plane_count) is not int or self.plane_count not in (2, 4):
            raise ValueError('plane_count 必须为 2 或 4')

    @property
    def roles(self):
        return ('leaf', 'spine') if self.topology == 'two-tier' else (
            'leaf', 'spine', 'superspine')

    def validate_plane(self, plane_id):
        return integer_id('plane_id', plane_id, 0, self.plane_count - 1)

    def validate_role(self, role):
        if role not in self.roles:
            raise ValueError(f'{self.topology} 不包含设备角色 {role!r}')
        return role

    def require_address_rules(self):
        if self.topology == 'three-tier':
            raise AddressRulesPending('three-tier 地址规则尚未提供，不能套用 two-tier 规则')


@dataclass(frozen=True)
class ClusterSize:
    """Operator inputs; counts apply uniformly to every Plane by default.

    A Rail may contain several Leafs. Do not derive rail_id from Leaf count or
    treat leaf_count as rail_count. Physical membership is separate data.
    """
    fabric: FabricSpec
    su_count_per_plane: int
    spine_count_per_plane: int
    leaf_count_per_plane: int
    rail_count_per_su: int
    leaf_id_start: int = 0
    spine_id_start: int = 0
    su_id_start: int = 0
    loopback_offset: int = 0
    loopback_ipv4_pool: str = LOOPBACK_IPV4_POOL

    def __post_init__(self):
        integer_id('su_count_per_plane', self.su_count_per_plane, 1, 64)
        integer_id('spine_count_per_plane', self.spine_count_per_plane, 1, 128)
        integer_id('leaf_count_per_plane', self.leaf_count_per_plane, 1, 16383)
        integer_id('rail_count_per_su', self.rail_count_per_su, 1,
                   4 if self.fabric.topology == 'two-tier' else 8)
        integer_id('leaf_id_start', self.leaf_id_start, 0, LEAF_ID_MAX)
        integer_id('spine_id_start', self.spine_id_start, 0, 127)
        integer_id('su_id_start', self.su_id_start, 0, 63)
        loopback_network = IPv4Network(self.loopback_ipv4_pool)
        integer_id('loopback_offset', self.loopback_offset, 0, loopback_network.num_addresses - 2)
        if self.su_id_start + self.su_count_per_plane - 1 > 63:
            raise ValueError('SU 结束 ID 超过 63，超出 Host–Leaf 地址编码范围')
        if self.leaf_id_start + self.leaf_count_per_plane - 1 > LEAF_ID_MAX:
            raise ValueError('Leaf 结束 ID 超出范围，会占用预留的 Spine ASN 号段')
        if self.spine_id_start + self.spine_count_per_plane - 1 > 127:
            raise ValueError('Spine 结束 ID 超过 127，超出 two-tier P2P 地址编码范围')
        if self.loopback_offset + self.fabric.plane_count * (
                self.leaf_count_per_plane + self.spine_count_per_plane) >= loopback_network.num_addresses:
            raise ValueError(f'整个集群的交换机总数与偏移超过 Loopback /{loopback_network.prefixlen} 可用范围')
        if self.fabric.topology == 'two-tier' and self.leaf_count_per_plane > 256:
            raise ValueError('two-tier 全互联时每 Plane 最多 256 台 Leaf，对应 Spine 的 256 条 /31')

    @property
    def leaves_per_su(self):
        count, remainder = divmod(self.leaf_count_per_plane, self.su_count_per_plane)
        return count if remainder == 0 else None

    @property
    def leaves_per_rail_if_uniform(self):
        if self.leaves_per_su is None:
            return None
        count, remainder = divmod(self.leaves_per_su, self.rail_count_per_su)
        return count if remainder == 0 else None

    def summary(self):
        return {'topology': self.fabric.topology, 'plane_count': self.fabric.plane_count,
                'per_plane': {'su_count': self.su_count_per_plane,
                              'spine_count': self.spine_count_per_plane,
                              'leaf_count': self.leaf_count_per_plane},
                'rail_count_per_su': self.rail_count_per_su,
                'leaf_id_start': self.leaf_id_start, 'spine_id_start': self.spine_id_start,
                'su_id_start': self.su_id_start, 'loopback_offset': self.loopback_offset,
                'leaves_per_su_if_uniform': self.leaves_per_su,
                'leaves_per_rail_if_uniform': self.leaves_per_rail_if_uniform,
                'total_switches': self.fabric.plane_count * (
                    self.leaf_count_per_plane + self.spine_count_per_plane),
                'address_reuse_between_planes': True,
                'loopback_address_reuse_between_planes': False,
                'loopback_scope': 'cluster-unique',
                'leaf_rail_membership': 'separate from hostname and Leaf identity'}

    def to_plan(self):
        """Uniform deployment is the default; uneven layouts need explicit input."""
        from .planning import TwoTierPlan
        per_rail = self.leaves_per_rail_if_uniform
        if per_rail is None or per_rail < 1:
            raise ValueError('均匀部署要求 Leaf 数能被 SU 数 × Rail 数整除，且每 Rail 至少一台 Leaf')
        return TwoTierPlan(self.fabric, self.su_count_per_plane,
                           self.spine_count_per_plane, self.rail_count_per_su, per_rail,
                           self.leaf_id_start, self.spine_id_start,
                           self.su_id_start, self.loopback_offset, self.loopback_ipv4_pool)
