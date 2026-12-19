"""Shared typed inputs for YAML, Excel and CLI."""
from dataclasses import dataclass, field, replace
from ipaddress import ip_network
from itertools import combinations
import re

from openpyxl import load_workbook

from .addressing import (AddressRulesPending, LOOPBACK_IPV4_POOL, RA24_LOOPBACK_IPV4_POOL,
                         integer_id, normalize_address_pool, normalize_loopback)
from .hardware import SN5610
from .models import ClusterSize, FabricSpec
from .parameters import validate_parameters
from .custom_settings import normalize_settings, validate_effective_login
from .mac import MACSpec
from .naming import validate_naming
from .management import resolve_management
from .network_modes.common import address_family
from .target import (DEFAULT_CUMULUS_VERSION, RA_24, default_cumulus_version,
                     normalize_cumulus_version, resolve_target,
                     DEFAULT_RA_VERSION, DEFAULT_PLATFORM, DEFAULT_SWITCH_MODEL)

ADDRESS_POOL_KEYS = ('host_address_pool', 'fabric_address_pool', 'loopback_pool')
ADDRESS_OPTION_KEYS = (*ADDRESS_POOL_KEYS, 'loopback_plane_prefix')


def default_ipv4_loopback_pool(ra_version):
    return RA24_LOOPBACK_IPV4_POOL if ra_version == RA_24 else LOOPBACK_IPV4_POOL


@dataclass(frozen=True)
class Tenant:
    name: str = 'tenant01'
    vni: int = 4001
    default: bool = True
    host_start: object = None
    host_end: object = None

    def __post_init__(self):
        if not isinstance(self.name, str) or not re.fullmatch(r'[A-Za-z][A-Za-z0-9_-]{0,30}', self.name):
            raise ValueError('Tenant 名称需为字母开头的 1–31 位字母、数字、下划线或连字符')
        if self.name in ('default', 'mgmt'):
            raise ValueError('Tenant 不能使用保留名称 default 或 mgmt')
        # This profile uses IPv4:VNI RD (16-bit local administrator).
        integer_id('tenant.vni', self.vni, 1, 65535)
        if type(self.default) is not bool:
            raise ValueError('tenant.default 必须为 true/false')
        if (self.host_start is None) != (self.host_end is None):
            raise ValueError('Tenant Host 范围的起止必须同时填写')
        if self.host_start is not None:
            integer_id('host_start', self.host_start, 0, 127)
            integer_id('host_end', self.host_end, self.host_start, 127)


@dataclass(frozen=True)
class GenerationSpec:
    size: ClusterSize
    hosts_per_su: object = None
    breakout: object = None
    links_per_pair: object = None
    overlay_spines: object = None
    tenants: tuple = field(default_factory=lambda: (Tenant(),))
    hosts_per_rack: int = 128
    defaults: dict = field(default_factory=dict)
    roles: dict = field(default_factory=dict)
    devices: dict = field(default_factory=dict)
    host_breakout: object = None
    fabric_breakout: object = None
    spine_downlink_ports: object = None
    mac: MACSpec = field(default_factory=MACSpec)
    fabric_address_family: str = 'ipv4'
    host_address_family: str = 'ipv4'
    network_mode: str = 'l3evpn'
    cumulus_version: str = DEFAULT_CUMULUS_VERSION
    interconnect_cable_length_status: str = 'unconfirmed'
    ra_version: str = DEFAULT_RA_VERSION
    platform: str = DEFAULT_PLATFORM
    switch_model: str = DEFAULT_SWITCH_MODEL
    hosts_per_leaf: object = None
    overlay_address_family: str = 'ipv4'
    naming: dict = field(default_factory=dict)
    management_subnet: object = None
    management_gateway: object = None
    host_address_pool: object = None
    fabric_address_pool: object = None
    loopback_pool: object = None
    loopback_plane_prefix: object = None

    def __post_init__(self):
        object.__setattr__(self, 'cumulus_version', normalize_cumulus_version(self.cumulus_version))
        if self.interconnect_cable_length_status not in ('unconfirmed', 'within_100m', 'over_100m'):
            raise ValueError('interconnect_cable_length_status 必须为 unconfirmed / within_100m / over_100m')
        self.size.fabric.require_address_rules()
        if not isinstance(self.network_mode, str) or self.network_mode not in ('l3evpn', 'pure_l3'):
            raise ValueError('network_mode 必须为 l3evpn 或 pure_l3')
        for name in ('fabric_address_family', 'overlay_address_family', 'host_address_family'):
            value = getattr(self, name)
            if not isinstance(value, str) or value not in ('ipv4', 'ipv6'):
                raise ValueError(name + ' 必须为 ipv4 或 ipv6')
        unsupported = []
        if self.overlay_address_family == 'ipv6':
            unsupported.append('overlay_address_family')
        if self.network_mode == 'l3evpn' and self.underlay_address_family == 'ipv6':
            unsupported.append('underlay_address_family')
        if unsupported:
            raise AddressRulesPending(', '.join(f'{name}=ipv6' for name in unsupported) + ' 尚未实现')
        if self.network_mode == 'pure_l3' and self.underlay_address_family != self.host_address_family:
            raise AddressRulesPending('Pure L3 的 Underlay 和 Host–Leaf 必须同为 IPv4 或同为 IPv6')
        target = self.target
        underlay = address_family(self.underlay_address_family)
        host = address_family(self.host_address_family)
        plane_prefix = self.loopback_plane_prefix
        if plane_prefix is not None:
            integer_id('loopback_plane_prefix', plane_prefix, 1, 30)
            if underlay.name != 'ipv4':
                raise ValueError('loopback_plane_prefix 仅支持 IPv4 Underlay')
        ipv4_loopback = default_ipv4_loopback_pool(self.ra_version)
        if self.size.loopback_ipv4_pool != ipv4_loopback:
            object.__setattr__(self, 'size', replace(self.size, loopback_ipv4_pool=ipv4_loopback))
        loopback_default = ipv4_loopback if underlay.name == 'ipv4' else underlay.loopback_pool
        pools = {}
        for key, default in zip(ADDRESS_POOL_KEYS, (host.host_pool, underlay.fabric_pool, loopback_default)):
            value = getattr(self, key)
            if value is not None:
                value = normalize_address_pool(value, key, default,
                    fixed_prefix=(key != 'loopback_pool' or plane_prefix is None))
                object.__setattr__(self, key, value)
            pools[key] = ip_network(value or default)
        for (left_key, left), (right_key, right) in combinations(pools.items(), 2):
            if left.version == right.version and left.overlaps(right):
                raise ValueError(f'{left_key} 与 {right_key} 的网段重叠')
        if self.network_mode == 'l3evpn' and self.size.spine_count_per_plane < 2:
            raise ValueError('two-tier 每 Plane 至少需要两台 Spine 参与 Overlay')
        plan = self.size.to_plan()
        if plane_prefix is not None:
            pool = pools['loopback_pool']
            if plane_prefix < pool.prefixlen or 2 ** (plane_prefix - pool.prefixlen) < plan.fabric.plane_count:
                raise ValueError(f'Loopback 总网段 {pool} 无法划出 {plan.fabric.plane_count} 个 /{plane_prefix} 子网')
            capacity = (1 << (32 - plane_prefix)) - 2
            required = plan.loopback_offset + plan.switches_per_plane
            if required > capacity:
                raise ValueError(f'每 Plane 的 Loopback /{plane_prefix} 容量不足：需要 {required} 个地址（含偏移），可用 {capacity} 个')
        if self.hosts_per_su is not None:
            integer_id('hosts_per_su', self.hosts_per_su, 1, 128)
        if self.hosts_per_leaf is not None:
            integer_id('hosts_per_leaf', self.hosts_per_leaf, 1, 128)
            derived = self.hosts_per_leaf * plan.leaves_per_rail
            if derived > 128:
                raise ValueError('hosts_per_leaf × leaves_per_rail 超过每 SU 的 128 个 Host 地址容量')
            if self.hosts_per_su is not None and self.hosts_per_su != derived:
                raise ValueError('hosts_per_su 必须等于 hosts_per_leaf × leaves_per_rail；也可只填写其中一种 Host 数')
            object.__setattr__(self, 'hosts_per_su', derived)
        integer_id('hosts_per_su', self.hosts_per_su, 1, 128)
        integer_id('hosts_per_rack', self.hosts_per_rack, 1, 128)
        validate_naming(self)
        object.__setattr__(self, 'defaults', normalize_settings(self.defaults, 'defaults'))
        validate_parameters(self.defaults, 'defaults')
        if not isinstance(self.roles, dict) or set(self.roles) - {'leaf', 'spine'}:
            raise ValueError('roles 只接受 leaf、spine 映射')
        object.__setattr__(self, 'roles', {role: normalize_settings(values, 'roles.' + role)
                                         for role, values in self.roles.items()})
        for role, values in self.roles.items():
            validate_parameters(values, 'roles.' + role)
        if not isinstance(self.devices, dict):
            raise ValueError('devices 必须为主机名到参数的映射')
        object.__setattr__(self, 'devices', {name: normalize_settings(values, 'devices.' + str(name))
                                           for name, values in self.devices.items()})
        names = {d['hostname'] for d in self.size.to_plan().device_plan()['devices']}
        for name, values in self.devices.items():
            if name not in names:
                raise ValueError('devices 中的设备不存在：' + str(name))
            validate_parameters(values, 'devices.' + name)
            if 'loopback' in values:
                values['loopback'] = normalize_loopback(values['loopback'], self.underlay_address_family, name)
        for device in self.size.to_plan().device_plan()['devices']:
            effective = {**self.defaults, **self.roles.get(device['role'], {}),
                         **self.devices.get(device['hostname'], {})}
            validate_effective_login(effective, device['hostname'])
            if effective.get('common_nv_set_enabled') and effective.get('common_nv_set'):
                from .nvset2yaml import command_assignments
                command_assignments(tuple(effective['common_nv_set']), target['schema_series'])
        resolve_management(self)
        if self.network_mode == 'pure_l3':
            if self.overlay_spines:
                raise ValueError('Pure L3 不使用 Overlay Spine；overlay_spines 请设为 auto 或空列表')
            if self.tenants and self.tenants != (Tenant(),):
                raise ValueError('Pure L3 使用 default VRF，不支持 Tenant/VNI；tenants 请留空')
            object.__setattr__(self, 'overlay_spines', ())
            object.__setattr__(self, 'tenants', ())
        if self.overlay_spines is None:
            object.__setattr__(self, 'overlay_spines',
                               (self.size.spine_id_start, self.size.spine_id_start + 1))
        _ = self.hardware
        if not isinstance(self.mac, MACSpec):
            raise ValueError('mac 必须为 MACSpec')
        if self.mac.ra_version != self.ra_version:
            object.__setattr__(self, 'mac', replace(self.mac, ra_version=self.ra_version))
        if self.mac.enabled:
            integer_id('MAC Leaf 结束 ID',
                       self.size.leaf_id_start + self.size.leaf_count_per_plane - 1, 0, self.mac.leaf_id_max)
            integer_id('MAC 下联结束 port-id', self.mac.port_id_start +
                       len(self.hardware.partition('leaf')['downlinks']) - 1, 0, self.mac.port_id_max)
        if self.links_per_pair is not None:
            integer_id('links_per_pair', self.links_per_pair, 1, 128)
        if self.network_mode == 'pure_l3':
            return
        if not isinstance(self.overlay_spines, (tuple, list)) or len(self.overlay_spines) != 2:
            raise ValueError('two-tier 必须选择两台不同的 Overlay Spine')
        for spine in self.overlay_spines:
            integer_id('overlay_spine_id', spine, self.size.spine_id_start,
                       self.size.spine_id_start + self.size.spine_count_per_plane - 1)
        if len(set(self.overlay_spines)) != 2:
            raise ValueError('two-tier 必须选择两台不同的 Overlay Spine')
        if not self.tenants or sum(t.default for t in self.tenants) != 1:
            raise ValueError('Tenant 表必须且只能有一个默认 Tenant')
        if len(self.tenants) > 256:
            raise ValueError('Spectrum-X 当前最多支持 256 个 Tenant VRF')
        if len({t.name for t in self.tenants}) != len(self.tenants):
            raise ValueError('Tenant 名称重复')
        if len({t.vni for t in self.tenants}) != len(self.tenants):
            raise ValueError('Tenant VNI 重复')
        for host in range(128):
            matches = [t for t in self.tenants if t.host_start is not None and
                       t.host_start <= host <= t.host_end]
            if len(matches) > 1:
                raise ValueError(f'Host ID {host} 同时匹配多个 Tenant')

    @property
    def target(self):
        target = resolve_target(self.ra_version, self.platform, self.switch_model, self.cumulus_version)
        if self.network_mode == 'pure_l3':
            target['template_name'] = (f'{self.platform}-{self.ra_version}-PUREL3-'
                                       f'U-{self.underlay_address_family.upper()}-H-{self.host_address_family.upper()}')
        elif self.host_address_family == 'ipv6':
            target['template_name'] += '-H-IPV6'
        return target

    @property
    def underlay_address_family(self):
        """Public Underlay name; fabric_address_family remains the legacy field."""
        return self.fabric_address_family

    @property
    def network_settings(self):
        return dict(network_mode=self.network_mode,
                    underlay_address_family=self.underlay_address_family,
                    overlay_address_family=self.overlay_address_family,
                    host_address_family=self.host_address_family)

    @property
    def pool_overrides(self):
        return {key: getattr(self, key) for key in ADDRESS_OPTION_KEYS if getattr(self, key) is not None}

    @property
    def hardware(self):
        return SN5610.for_planes(self.size.fabric.plane_count, self.breakout,
                                  host_breakout=self.host_breakout,
                                  fabric_breakout=self.fabric_breakout,
                                  spine_downlink_ports=self.spine_downlink_ports)

    def tenant_for_host(self, host):
        for tenant in self.tenants:
            if tenant.host_start is not None and tenant.host_start <= host <= tenant.host_end:
                return tenant
        return next(t for t in self.tenants if t.default)

    @property
    def hosts_per_leaf_range(self):
        minimum, remainder = divmod(self.hosts_per_su, self.size.leaves_per_rail_if_uniform)
        return minimum, minimum + bool(remainder)

    def parameters_for(self, device):
        return {**self.defaults, **self.roles.get(device['role'], {}),
                **self.devices.get(device.get('device_key', device['hostname']), {})}


FABRIC_KEYS = {'topology', 'plane_count', 'su_count', 'spine_count', 'leaf_count',
               'rail_count', 'leaves_per_rail', 'hosts_per_su', 'hosts_per_leaf', 'breakout',
               'links_per_pair', 'overlay_spines', 'hosts_per_rack', 'model', 'cumulus_version', 'ra_version', 'platform',
               'leaf_id_start', 'spine_id_start', 'su_id_start', 'loopback_offset',
               'host_breakout', 'fabric_breakout', 'spine_downlink_ports',
               'fabric_address_family', 'underlay_address_family', 'overlay_address_family',
               'host_address_family', 'network_mode',
               'interconnect_cable_length_status', 'management_subnet', 'management_gateway', *ADDRESS_OPTION_KEYS}


def spec_from_fabric(fabric, tenants=(Tenant(),), **parameters):
    """Normalize the shared flat Fabric schema before typed model validation."""
    fabric = dict(fabric)
    if set(fabric) - FABRIC_KEYS:
        raise ValueError('Fabric 未知参数：' + repr(set(fabric) - FABRIC_KEYS))
    if 'underlay_address_family' in fabric:
        if ('fabric_address_family' in fabric and
                fabric['fabric_address_family'] != fabric['underlay_address_family']):
            raise ValueError('underlay_address_family 与旧参数 fabric_address_family 不一致；请保留一个参数')
        fabric['fabric_address_family'] = fabric.pop('underlay_address_family')
    for key in ['plane_count', 'su_count', 'spine_count', 'rail_count']:
        if fabric.get(key) is None:
            raise ValueError('Fabric 缺少 ' + key)
    if fabric.get('hosts_per_su') is None and fabric.get('hosts_per_leaf') is None:
        raise ValueError('Fabric 需填写 hosts_per_su 或 hosts_per_leaf')
    text_keys = {'topology', 'model', 'cumulus_version', 'overlay_spines', 'ra_version', 'platform',
                 'fabric_address_family', 'underlay_address_family', 'overlay_address_family',
                 'host_address_family', 'network_mode',
                 'interconnect_cable_length_status', 'management_subnet', 'management_gateway', *ADDRESS_POOL_KEYS}
    for key in FABRIC_KEYS - text_keys:
        value = fabric.get(key)
        if isinstance(value, str) and re.fullmatch(r'[0-9]+', value.strip()):
            fabric[key] = int(value.strip())
    fabric_spec = FabricSpec(fabric.get('topology', 'two-tier'), fabric['plane_count'])
    integer_id('su_count', fabric['su_count'], 1, 64)
    integer_id('rail_count', fabric['rail_count'], 1,
               4 if fabric_spec.topology == 'two-tier' else 8)
    integer_id('spine_count', fabric['spine_count'], 1, 128)
    leaf_count = fabric.get('leaf_count')
    if leaf_count is not None:
        integer_id('leaf_count', leaf_count, 1, 16383)
    per_rail = fabric.get('leaves_per_rail')
    if per_rail is not None:
        integer_id('leaves_per_rail', per_rail, 1, 256)
        derived = fabric['su_count'] * fabric['rail_count'] * per_rail
        if leaf_count is not None and leaf_count != derived:
            raise ValueError('Fabric：leaf_count 与 leaves_per_rail 推导的数量不一致')
        leaf_count = derived
    if leaf_count is None:
        raise ValueError('Fabric 需填写 leaf_count 或 leaves_per_rail')
    ra_version = fabric.get('ra_version', DEFAULT_RA_VERSION)
    size = ClusterSize(fabric_spec, fabric['su_count'], fabric['spine_count'],
                       leaf_count, fabric['rail_count'],
                       *(0 if fabric.get(k) is None else fabric[k] for k in
                         ['leaf_id_start', 'spine_id_start', 'su_id_start', 'loopback_offset']),
                       loopback_ipv4_pool=default_ipv4_loopback_pool(ra_version))
    overlay = fabric.get('overlay_spines')
    if overlay is None or overlay == 'auto':
        overlay = None
    elif isinstance(overlay, str):
        try:
            overlay = tuple(int(part.strip()) for part in overlay.split(','))
        except ValueError as error:
            raise ValueError('overlay_spines 应为 Spine ID 列表或逗号分隔文本') from error
    elif isinstance(overlay, (list, tuple)):
        overlay = tuple(overlay)
    else:
        raise ValueError('overlay_spines 应为 Spine ID 列表或逗号分隔文本')
    links = fabric.get('links_per_pair')
    breakout = fabric.get('breakout')
    return GenerationSpec(size, fabric.get('hosts_per_su'),
                          None if breakout == 'auto' else breakout,
                          None if links == 'auto' else links, overlay, tuple(tenants),
                          fabric.get('hosts_per_rack', 128),
                          host_breakout=None if fabric.get('host_breakout') == 'auto' else fabric.get('host_breakout'),
                          fabric_breakout=None if fabric.get('fabric_breakout') == 'auto' else fabric.get('fabric_breakout'),
                          spine_downlink_ports=fabric.get('spine_downlink_ports'),
                          fabric_address_family=fabric.get('fabric_address_family', 'ipv4'),
                          host_address_family=fabric.get('host_address_family', 'ipv4'),
                          network_mode=fabric.get('network_mode', 'l3evpn'),
                          cumulus_version=fabric.get('cumulus_version', default_cumulus_version(ra_version)),
                          ra_version=ra_version,
                          platform=fabric.get('platform', DEFAULT_PLATFORM),
                          switch_model=fabric.get('model', DEFAULT_SWITCH_MODEL),
                          interconnect_cable_length_status=fabric.get('interconnect_cable_length_status', 'unconfirmed'),
                          hosts_per_leaf=fabric.get('hosts_per_leaf'),
                          overlay_address_family=fabric.get('overlay_address_family', 'ipv4'),
                          management_subnet=fabric.get('management_subnet'),
                          management_gateway=fabric.get('management_gateway'),
                          **{key: fabric.get(key) for key in ADDRESS_OPTION_KEYS},
                          **parameters)


def read_excel(filename):
    book = load_workbook(filename, read_only=True, data_only=False)
    try:
        if 'Fabric' not in book or 'Tenants' not in book:
            raise ValueError('输入工作簿必须包含 Fabric 和 Tenants 表')
        fabric = {}
        for row_number, row in enumerate(book['Fabric'].iter_rows(values_only=True), 1):
            if row_number == 1 or not row or row[0] is None:
                continue
            key, value = row[:2]
            location = f'Fabric 第 {row_number} 行'
            if key not in FABRIC_KEYS:
                raise ValueError(location + '：未知参数 ' + str(key))
            if key in fabric:
                raise ValueError(location + '：参数重复 ' + key)
            if isinstance(value, str) and value.startswith('='):
                raise ValueError(location + '：输入值不接受公式，请填写实际值')
            fabric[key] = value
        sheet_rows = list(book['Tenants'].iter_rows(values_only=True))
        expected = ['name', 'vni', 'default', 'host_start', 'host_end']
        if not sheet_rows or list(sheet_rows[0][:5]) != expected:
            raise ValueError('Tenants 表头应为 ' + ', '.join(expected))
        tenants = []
        for row_number, row in enumerate(sheet_rows[1:], 2):
            if all(value is None for value in row):
                continue
            values = dict(zip(expected, row[:5]))
            for key in ['vni', 'host_start', 'host_end']:
                value = values[key]
                if isinstance(value, str) and re.fullmatch(r'[0-9]+', value.strip()):
                    values[key] = int(value.strip())
            if values['vni'] is None:
                values['vni'] = 4001 + len(tenants)
            if values['default'] is None:
                values['default'] = not tenants
            elif isinstance(values['default'], str) and values['default'].lower() in ('true', 'false'):
                values['default'] = values['default'].lower() == 'true'
            try:
                tenants.append(Tenant(**values))
            except ValueError as error:
                raise ValueError(f'Tenants 第 {row_number} 行：{error}') from error
        return spec_from_fabric(fabric, tenants or (Tenant(),))
    finally:
        book.close()
