"""Cluster-wide eth0 allocation, independent of export scope and hostnames."""
from ipaddress import IPv4Address, IPv4Interface, IPv4Network


def _gateway(value):
    if not isinstance(value, str):
        raise ValueError('management_gateway 必须为 IPv4 地址')
    try:
        return IPv4Address(value)
    except ValueError as error:
        raise ValueError('management_gateway 必须为 IPv4 地址') from error


def _host(address, network):
    return (address in network and address not in
            (network.network_address, network.broadcast_address)
            and not address.is_multicast and not address.is_unspecified)


def management_pool(subnet, gateway):
    if subnet is None and gateway is None:
        return None
    if not isinstance(subnet, str) or '/' not in subnet or gateway is None:
        raise ValueError('请同时填写 management_subnet（IPv4 CIDR 网段）和 management_gateway')
    try:
        network = IPv4Network(subnet, strict=True)
    except ValueError as error:
        raise ValueError('management_subnet 必须为对齐的 IPv4 CIDR 网段') from error
    gw = _gateway(gateway)
    if network.prefixlen > 30 or not _host(gw, network):
        raise ValueError('management_gateway 必须是管理网段内的可用主机地址')
    return network, gw


def validate_override(values):
    if 'management_ip' in values:
        value = values['management_ip']
        try:
            if not isinstance(value, str) or '/' not in value:
                raise ValueError()
            interface = IPv4Interface(value)
            if not _host(interface.ip, interface.network):
                raise ValueError()
        except ValueError as error:
            raise ValueError('management_ip 必须为带掩码的 IPv4 可用主机地址，例如 192.168.100.10/22') from error
    if 'management_gateway' in values:
        _gateway(values['management_gateway'])


def resolve_management(spec, inherit=False):
    """Reserve network/broadcast/gateway; switch_id indexes remaining hosts.

    Loopback offsets reserve the same number of positions here. Explicit
    overrides do not release automatic positions or renumber other switches.
    """
    devices = spec.size.to_plan().device_plan()['devices']
    pool = management_pool(spec.management_subnet, spec.management_gateway)
    if pool and max(d['switch_id'] for d in devices) > pool[0].num_addresses - 3:
        raise ValueError('管理网段容量不足：需容纳整个集群、Loopback 偏移及预留网关')
    result, used, gateways = {}, {}, set()
    for device in devices:
        key = device['hostname']
        overrides = {} if inherit else spec.devices.get(key, {})
        address, gateway = None, None
        if pool:
            network, gw = pool
            offset = device['switch_id']
            if offset >= int(gw) - int(network.network_address):
                offset += 1
            address = str(network.network_address + offset) + '/' + str(network.prefixlen)
            gateway = str(gw)
        address = overrides.get('management_ip', address)
        gateway = overrides.get('management_gateway', gateway)
        if address is None and gateway is None:
            result[key] = dict(mode='dhcp', ip=None, gateway=None)
            continue
        if address is None or gateway is None:
            raise ValueError(key + '：静态管理配置需要 management_ip 和 management_gateway')
        interface, gw = IPv4Interface(address), _gateway(gateway)
        if not _host(gw, interface.network) or interface.ip == gw:
            raise ValueError(key + '：管理网关必须与管理 IP 同网段，且为不同的可用主机地址')
        if interface.ip in used:
            raise ValueError('管理 IP 重复：' + key + ' / ' + used[interface.ip] + ' / ' + str(interface.ip))
        used[interface.ip] = key
        gateways.add(gw)
        result[key] = dict(mode='static', ip=str(interface), gateway=str(gw))
    if gateways.intersection(used):
        raise ValueError('管理 IP 与管理网关冲突：' + str(sorted(gateways.intersection(used))[0]))
    return result


def apply_management(config, settings):
    if settings['mode'] == 'static':
        config['interface']['eth0'] = {
            'type': 'eth', 'vrf': 'mgmt', 'ipv4': {
                'dhcp-client': {'state': 'disabled'},
                'address': {settings['ip']: {}}, 'gateway': {settings['gateway']: {}}}}


def management_details(config):
    ipv4 = config['interface']['eth0'].get('ipv4', {})
    return dict(ip=next(iter(ipv4.get('address', {})), None),
                gateway=next(iter(ipv4.get('gateway', {})), None))
