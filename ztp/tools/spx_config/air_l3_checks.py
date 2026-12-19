"""Pure L3 route checks in AIR; empty or default-only tables cannot pass."""
import ipaddress
import json

from .addressing import HOST_IPV4_POOL, LOOPBACK_IPV4_POOL

BGP_ROUTES = "sudo -n vtysh -c 'show bgp ipv4 unicast json'"
KERNEL_ROUTES = 'ip -j -4 route show table main'


def inspect_host_routes(expected, execute, result):
    required = sorted(set(expected.get('host_prefixes', [])))
    if not required:
        result['checks'].append(dict(check='fabric_host_routes', skipped=True,
                                     reason='no_selected_hosts'))
        return
    check = dict(check='fabric_host_routes', passed=False, vrf='default', expected=len(required))
    result['checks'].append(check)
    try:
        outputs = [execute(command, 30) for command in (BGP_ROUTES, KERNEL_ROUTES)]
        if any(output['exit'] for output in outputs):
            raise ValueError('Pure L3 route query failed')
        bgp, kernel = [json.loads(output['stdout']) for output in outputs]
        if not isinstance(bgp, dict) or not isinstance(bgp.get('routes'), dict) or not isinstance(kernel, list):
            raise ValueError('Unexpected Pure L3 route JSON structure')
        bgp_prefixes = [ipaddress.ip_network(p, strict=False) for p in bgp['routes'] if bgp['routes'][p]]
        kernel_prefixes = [ipaddress.ip_network(r['dst'], strict=False) for r in kernel
            if r.get('dst') not in (None, 'default') and
            r.get('type') not in ('unreachable', 'blackhole', 'prohibit', 'throw')]
        host_pool = ipaddress.ip_network(expected.get('host_address_pool', HOST_IPV4_POOL))
        loopbacks = {ipaddress.ip_network(p) for p in expected.get('plane_loopbacks', [])}
        if not loopbacks:
            default_loopback_pool = ipaddress.ip_network(LOOPBACK_IPV4_POOL)
            loopbacks = {p for p in bgp_prefixes if p.version == 4 and p.prefixlen == 32
                         and p.subnet_of(default_loopback_pool)}
        unexpected = sorted(str(p) for p in bgp_prefixes if p not in loopbacks and not (
            p.version == 4 and p.subnet_of(host_pool) and 18 <= p.prefixlen <= 31))
        details = []
        for prefix in required:
            network = ipaddress.ip_network(prefix)
            matches = lambda routes: sorted(str(p) for p in routes
                if p.version == 4 and p.subnet_of(host_pool) and network.subnet_of(p))
            advertised, installed = matches(bgp_prefixes), matches(kernel_prefixes)
            details.append(dict(prefix=prefix, bgp_routes=advertised, installed_routes=installed,
                                passed=bool(advertised and installed)))
        check.update(routes=details, unexpected_bgp_prefixes=unexpected,
                     passed=not unexpected and all(r['passed'] for r in details))
    except Exception as error:
        check['error'] = type(error).__name__ + ': ' + str(error)[:512]
