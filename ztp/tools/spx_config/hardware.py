"""SN5610 port groups. Plane count supplies a default, not a breakout constraint."""
from dataclasses import dataclass

from .addressing import integer_id


@dataclass(frozen=True)
class SN5610:
    breakout: int
    spine_blocking_ratio: str = '1:1'
    host_breakout: object = None
    fabric_breakout: object = None
    spine_downlink_ports: object = None

    def __post_init__(self):
        if type(self.breakout) is not int or self.breakout not in (2, 4):
            raise ValueError('SN5610 breakout 必须为 2 或 4')
        if self.spine_blocking_ratio not in ('1:1', '3:1'):
            raise ValueError('Spine blocking_ratio 必须为 1:1 或 3:1')
        for name in ('host_breakout', 'fabric_breakout'):
            value = getattr(self, name)
            if value is not None and (type(value) is not int or value not in (2, 4)):
                raise ValueError(name + ' 必须为 2 或 4')
        if self.spine_downlink_ports is not None:
            integer_id('spine_downlink_ports', self.spine_downlink_ports, 1, 64)

    @property
    def speed(self):
        return '400G' if self.breakout == 2 else '200G'

    def ports(self, first, last, breakout=None):
        integer_id('first_port', first, 1, 64)
        integer_id('last_port', last, first, 64)
        return [f'swp{physical}s{lane}'
                for physical in range(first, last + 1)
                for lane in range(self.breakout if breakout is None else breakout)]

    def breakout_for(self, role, direction):
        value = self.host_breakout if role == 'leaf' and direction == 'downlinks' else self.fabric_breakout
        return self.breakout if value is None else value

    def speed_gbps(self, role, direction):
        return 800 // self.breakout_for(role, direction)

    def port_groups(self, role):
        if role not in ('leaf', 'spine', 'superspine'):
            raise ValueError('不支持的设备角色：' + str(role))
        boundary = 48 if role == 'spine' and self.spine_blocking_ratio == '3:1' else 32
        if role == 'spine' and self.spine_downlink_ports is not None:
            boundary = self.spine_downlink_ports
        groups = []
        for direction, first, last in [('downlinks', 1, boundary), ('uplinks', boundary + 1, 64)]:
            if first <= last:
                factor = self.breakout_for(role, direction)
                groups.append({'direction': direction, 'first': first, 'last': last,
                               'breakout': factor, 'speed': str(800 // factor) + 'G'})
        return groups

    def partition(self, role):
        result = {'downlinks': [], 'uplinks': []}
        for group in self.port_groups(role):
            result[group['direction']] = self.ports(group['first'], group['last'], group['breakout'])
        return result

    @classmethod
    def for_planes(cls, plane_count, breakout=None, spine_blocking_ratio='1:1', **options):
        if plane_count not in (2, 4):
            raise ValueError('plane_count 必须为 2 或 4')
        return cls(plane_count if breakout is None else breakout, spine_blocking_ratio, **options)
