"""Public parameters and supported per-device overrides."""
from .addressing import integer_id
from .management import validate_override
from .custom_settings import LOGIN_KEYS, COMMAND_KEYS, validate_settings, validate_effective_login


def validate_parameters(values, location):
    if not isinstance(values, dict):
        raise ValueError(location + ' 必须为参数映射')
    allowed = {'mtu', 'ntp_servers', 'roce_enabled', 'overlay_ttl', 'bgp_multipaths',
               'tenant_bgp_multipaths', 'bgp_lldp_enabled', 'telemetry_enabled',
               'management_ip', 'management_gateway', 'loopback'} | LOGIN_KEYS | COMMAND_KEYS
    if set(values) - allowed:
        raise ValueError(location + ' 未知公共参数：' + repr(set(values) - allowed))
    validate_settings(values, location)
    if 'loopback' in values and not location.startswith('devices.'):
        raise ValueError('loopback 仅支持 devices 逐台覆盖')
    if {'management_ip', 'management_gateway'}.intersection(values):
        if not location.startswith('devices.'):
            raise ValueError('逐台管理 IP / 网关仅支持 devices；公共网段和网关请填写 fabric.management_subnet / management_gateway')
        validate_override(values)
    if 'mtu' in values:
        integer_id(location + '.mtu', values['mtu'], 1500, 9216)
    if 'overlay_ttl' in values:
        integer_id(location + '.overlay_ttl', values['overlay_ttl'], 2, 255)
    for name in ('bgp_multipaths', 'tenant_bgp_multipaths'):
        if name in values:
            if values[name] == 'auto':
                continue
            integer_id(location + '.' + name, values[name], 1, 256)
    if 'bgp_lldp_enabled' in values and type(values['bgp_lldp_enabled']) is not bool:
        raise ValueError(location + '.bgp_lldp_enabled 必须为 true/false')
    if 'roce_enabled' in values and type(values['roce_enabled']) is not bool:
        raise ValueError(location + '.roce_enabled 必须为 true/false')
    if 'telemetry_enabled' in values and type(values['telemetry_enabled']) is not bool:
        raise ValueError(location + '.telemetry_enabled 必须为 true/false')
    if 'ntp_servers' in values:
        servers = values['ntp_servers']
        if not isinstance(servers, list) or not servers or any(
                not isinstance(s, str) or not s or any(c.isspace() for c in s) or
                s.startswith('-') for s in servers):
            raise ValueError(location + '.ntp_servers 必须为非空服务器名称/IP 列表')
        if len(set(servers)) != len(servers):
            raise ValueError(location + '.ntp_servers 存在重复值')


def resolve_bgp_multipaths(value, uplink_count):
    """Auto chooses the smallest offered limit strictly above used uplinks.

    Explicit legacy integer values remain readable for saved revisions.
    """
    if value != 'auto':
        integer_id('bgp_multipaths', value, 1, 256)
        return value
    integer_id('uplink_count', uplink_count, 0, 256)
    for limit in (128, 256):
        if limit > uplink_count:
            return limit
    raise ValueError('上联数量达到 256，没有更大的自动 ECMP 选项；请明确规划 multipaths')


def resolve_device_parameters(spec, device, uplink_count, inherit=False, omit=None):
    """One parameter resolver for generated configs and device editor previews."""
    parameters = {**spec.defaults, **spec.roles.get(device['role'], {})}
    if not inherit:
        parameters.update({key:value for key,value in spec.devices.get(
            device.get('device_key', device['hostname']), {}).items() if key != omit})
    parameters['bgp_multipaths'] = resolve_bgp_multipaths(
        parameters.get('bgp_multipaths', 'auto'), uplink_count)
    if parameters.get('tenant_bgp_multipaths', 'auto') == 'auto':
        parameters['tenant_bgp_multipaths'] = parameters['bgp_multipaths']
    parameters.setdefault('bgp_lldp_enabled', True)
    parameters.setdefault('telemetry_enabled', True)
    parameters.setdefault('login_enabled', False)
    parameters.setdefault('login_username', 'cumulus')
    parameters.setdefault('common_nv_set_enabled', False)
    parameters.setdefault('common_nv_set', [])
    return parameters


def apply_parameters(config, parameters, *, underlay_unicast='ipv4-unicast'):
    validate_effective_login(parameters, '设备')
    if parameters.get('login_enabled', False):
        config['system'].setdefault('aaa', {}).setdefault('user', {})[
            parameters.get('login_username', 'cumulus')] = {
                'role': 'system-admin', 'hashed-password': parameters['login_password_hash']}
    if 'bgp_multipaths' in parameters:
        integer_id('resolved bgp_multipaths', parameters['bgp_multipaths'], 1, 256)
        config['vrf']['default']['router']['bgp']['address-family'][underlay_unicast][
            'multipaths'] = {'ebgp': parameters['bgp_multipaths']}
    if 'mtu' in parameters:
        for name, interface in config['interface'].items():
            if name.startswith('swp') and 's' in name[3:]:
                interface['link']['mtu'] = parameters['mtu']
    if 'ntp_servers' in parameters:
        config['system']['ntp']['server'] = {
            server: {'association-type': 'server'} for server in parameters['ntp_servers']}
    if 'roce_enabled' in parameters:
        enabled = parameters['roce_enabled']
        config['qos']['roce']['state'] = 'enabled' if enabled else 'disabled'
        for name, interface in config['interface'].items():
            if name.startswith('swp') and 's' in name[3:]:
                interface['qos']['pfc-watchdog']['state'] = 'enable' if enabled else 'disable'
    overlay = config['vrf']['default']['router']['bgp']['peer-group'].get('overlay')
    if overlay is not None and 'overlay_ttl' in parameters:
        overlay['multihop-ttl'] = parameters['overlay_ttl']
