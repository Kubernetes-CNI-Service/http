"""AIR network-mode capabilities; independent of production configuration generation."""
import json
from dataclasses import dataclass
from ipaddress import IPv4Network
from pathlib import Path

from .addressing import HOST_IPV4_POOL
from .target import DEFAULT_RA_VERSION, RA_24, default_cumulus_version
from .web_identity import AccessError

AIR_OOB = IPv4Network('192.168.200.0/24')


@dataclass(frozen=True)
class AirNetwork:
    mode: str
    host_pool: str = HOST_IPV4_POOL
    ra_version: str = DEFAULT_RA_VERSION
    cumulus_version: str = default_cumulus_version(DEFAULT_RA_VERSION)

    @property
    def requires_overlay(self):
        return self.mode == 'l3evpn'

    @property
    def label(self):
        return 'L3EVPN' if self.requires_overlay else 'Pure L3'

    @property
    def switch_image_override(self):
        return f'cumulus-vx-{self.cumulus_version}' if self.ra_version == RA_24 else None

    def adapt_router(self, router):
        router.pop('adaptive-routing', None)
        if self.ra_version == RA_24 and 'bfd' in router:
            router['bfd'].pop('offload', None)
            router['bfd']['offload-mode'] = 'control-plane'

    def adaptations(self, base, multiplane=None):
        result = list(base)
        if not self.requires_overlay:
            result[4] = ('移除未选设备的邻居；Leaf 的 default VRF 汇总及不可达匹配沿用源规划，'
                         '不随仿真 Host 数量缩小。保留 DC PIC 配置，不验证硬件收敛性能。')
        if multiplane is not None:
            multi = list(multiplane)
            if not self.requires_overlay:
                multi[0] = '多个 Plane 保留硬件多平面的 Host–Leaf IP/MAC，交换机 default VRF 路由按 Plane 隔离。'
            result = result[:5] + multi + [result[-1]]
        if self.ra_version == RA_24:
            result.append('RA 2.4 使用 Cumulus VX 5.19.0，BFD 在 VX 中使用软件模式并保留源定时器。')
        return result


def source_network(root):
    path = Path(root) / 'report.json'
    report = json.loads(path.read_text()) if path.is_file() else {}
    ra_version = report.get('ra_version', DEFAULT_RA_VERSION)
    cumulus_version = report.get('cumulus_version', default_cumulus_version(ra_version))
    if ra_version == RA_24 and cumulus_version != default_cumulus_version(RA_24):
        raise AccessError(400, 'RA 2.4 AIR 来源需要 Cumulus 5.19.0 配置。')
    mode = report.get('network_mode', 'l3evpn')
    if mode not in ('l3evpn', 'pure_l3') or report.get('topology', 'two-tier') != 'two-tier':
        raise AccessError(400, 'AIR 当前支持 Two-tier IPv4 的 L3EVPN 和 Pure L3 来源配置。')
    network = AirNetwork(mode, report.get('host_subnets', {}).get('pool', HOST_IPV4_POOL),
                         ra_version, cumulus_version)
    families = [report.get('underlay_address_family', report.get('fabric_address_family', 'ipv4')),
                report.get('host_address_family', 'ipv4')]
    if network.requires_overlay:
        families.append(report.get('overlay_address_family', 'ipv4'))
    if any(f != 'ipv4' for f in families):
        raise AccessError(400, 'AIR 当前仅支持 IPv4 来源配置。')
    return network
