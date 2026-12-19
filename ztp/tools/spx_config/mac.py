"""User-defined Leaf downlink and host rail VF MAC addressing."""
from dataclasses import dataclass
import re

from .addressing import integer_id
from .routing import LEAF_ID_MAX
from .target import DEFAULT_RA_VERSION, RA_24

LEGACY_VF_OUI = '00:2c:c9'
RA24_VF_OUI = '00:02:c9'


def _oui(name, value):
    if not isinstance(value, str) or not re.fullmatch(r'(?:[0-9a-fA-F]{2}:){2}[0-9a-fA-F]{2}', value):
        raise ValueError(name + ' 必须为三字节 OUI，例如 2c:5e:ab')
    if int(value[:2], 16) & 1:
        raise ValueError(name + ' 必须为单播 MAC 前缀')
    return value.lower()


@dataclass(frozen=True)
class MACSpec:
    enabled: bool = False
    leaf_oui: str = '2c:5e:ab'
    vf_oui: str = LEGACY_VF_OUI
    port_id_start: int = 0
    ra_version: str = DEFAULT_RA_VERSION

    def __post_init__(self):
        if type(self.enabled) is not bool:
            raise ValueError('mac.enabled 必须为 true/false')
        object.__setattr__(self, 'leaf_oui', _oui('mac.leaf_oui', self.leaf_oui))
        object.__setattr__(self, 'vf_oui', _oui('mac.vf_oui', self.vf_oui))
        integer_id('mac.port_id_start', self.port_id_start, 0, 1)
        if self.leaf_oui == self.effective_vf_oui:
            raise ValueError('Leaf 和 VF 必须使用不同 MAC 前缀')

    @classmethod
    def from_mapping(cls, values, *, ra_version=DEFAULT_RA_VERSION):
        allowed = {'enabled', 'leaf_oui', 'vf_oui', 'port_id_start'}
        if not isinstance(values, dict) or set(values) - allowed:
            raise ValueError('mac 必须为 enabled/leaf_oui/vf_oui/port_id_start 参数映射')
        return cls(**values, ra_version=ra_version)

    @property
    def effective_vf_oui(self):
        # The shipped 2.3.2 prefix was written explicitly by older examples.
        if self.ra_version == RA_24 and self.vf_oui == LEGACY_VF_OUI:
            return RA24_VF_OUI
        return self.vf_oui

    @property
    def leaf_port_id_bits(self):
        return 12 if self.ra_version == RA_24 else 8

    @property
    def leaf_id_max(self):
        return LEAF_ID_MAX if self.ra_version == RA_24 else 255

    @property
    def port_id_max(self):
        return (1 << self.leaf_port_id_bits) - 1

    @property
    def vf_host_id_bits(self):
        return 16 if self.ra_version == RA_24 else 8

    def leaf_mac(self, leaf_id, port_id):
        integer_id('MAC leaf_id', leaf_id, 0, self.leaf_id_max)
        integer_id('MAC port_id', port_id, 0, self.port_id_max)
        if self.ra_version == RA_24:
            suffix = ((leaf_id & 0xfff) << 12) | port_id
            return f'{self.leaf_oui}:{suffix.to_bytes(3, "big").hex(":")}'
        return f'{self.leaf_oui}:00:{leaf_id:02x}:{port_id:02x}'

    def vf_mac(self, host_id, rail_id):
        integer_id('MAC host_id', host_id, 0, (1 << self.vf_host_id_bits) - 1)
        integer_id('MAC rail_id', rail_id, 0, 15)
        if self.ra_version == RA_24:
            return f'{self.effective_vf_oui}:{host_id >> 8:02x}:{host_id & 0xff:02x}:{rail_id:02x}'
        return f'{self.effective_vf_oui}:{host_id:02x}:{rail_id:02x}:00'
