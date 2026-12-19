"""Associate each check with its own node/attempt command evidence, including older runs."""
import shlex
from collections import defaultdict, deque


COMMANDS = {
    'bgp': ('nv show vrf default router bgp neighbor -o json',),
    'evpn_sessions': ('nv show vrf default router bgp neighbor -o json',),
    'bfd': ('nv show vrf default router bfd peers -o json',),
    'evpn_table': ("sudo -n vtysh -c 'show bgp l2vpn evpn route json'",),
    'host_interfaces': ('ip -j -4 address show',),
    'host_routes': ('ip -j -4 route show table main',),
    'host_address_routes_mtu': ('ip -j -4 address show', 'ip -j -4 route show table main'),
    'host_bond': ('ip -j -4 address show', 'ip -j -d link show'),
    'static_neighbors': ('ip -j -4 neigh show',),
    'switch_interfaces': ('ip -j address show',),
    'fabric_ecmp': ('ip -j -4 route show table all', 'ip -j nexthop show'),
    'evpn_type5': ("sudo -n vtysh -c 'show bgp l2vpn evpn route json'",),
    'evpn_type2': ("sudo -n vtysh -c 'show bgp l2vpn evpn route json'",),
    'loopback_routes': ('ip -j -4 route show table all',),
    'fabric_host_routes': ("sudo -n vtysh -c 'show bgp ipv4 unicast json'", 'ip -j -4 route show table main'),
    **{key: ('nv config show --expand',) for key in
       ('loopback_config', 'routing_config', 'interface_config', 'vtep_config', 'evpn_config', 'lldp_config')},
}


def associate_commands(node, historical=False):
    """Bind exact query inputs; never use unrelated commands as fallback evidence.

    Ping matches source interface AND target, consuming repeated probes in execution
    order. Shared data (BGP/EVPN, configuration checks) can reference the same query.
    Existing explicit references, including empty lists, are authoritative.
    """
    commands = node.get('commands', [])
    by_command = defaultdict(list)
    probes = defaultdict(deque)
    for index, command in enumerate(commands):
        command.setdefault('id', f'cmd-{index+1}')
        text = command.get('command')
        if not isinstance(text, str):
            continue
        by_command[text].append(command['id'])
        try:
            args = shlex.split(text)
        except ValueError:
            continue
        if args and args[0]=='ping' and '-I' in args and args.index('-I')+1<len(args)-1:
            probes[(args[args.index('-I')+1],args[-1])].append(command['id'])
    valid = {c['id'] for c in commands}
    checks = node.setdefault('checks', [])
    if node.get('error_check') and not node.get('passed') and not any(c['check']==node['error_check'] for c in checks):
        checks.append(dict(check=node['error_check'],passed=False,error=node.get('error'),
                           error_detail=node.get('error_detail')))
    for check in checks:
        if 'command_refs' in check:
            check['command_refs'] = [ref for ref in check['command_refs'] if ref in valid]
            continue
        kind = check['check']
        refs = []
        if not check.get('skipped'):
            if kind in ('control_ping', 'control_route'):
                # Pair each measured probe with its warm-up and each route lookup
                # with the shared table snapshot, using the exact command strings.
                fields = ('warmup_command', 'command') if kind == 'control_ping' else ('command', 'lookup_command')
                for field in fields:
                    query = check.get(field)
                    if query and by_command[query]:
                        refs.append(by_command[query][0])
            elif kind=='jumbo_ping':
                matches = probes[(check.get('interface'),check.get('address'))]
                if matches:
                    refs = [matches.popleft()]
            elif kind=='bond_counters':
                refs = list(by_command['ip -j -s link show'])
            else:
                queries = (check['command'],) if kind in (
                    'ra_evidence','tenant_fib','tenant_bgp','weighted_ecmp',
                    'control_evidence','control_links','control_address','control_default_route',
                    'control_route_removed','applied_config','bgp'
                ) and check.get('command') else COMMANDS.get(kind, ())
                refs = [by_command[query][0] for query in queries if by_command[query]]
        check['command_refs'] = list(dict.fromkeys(refs))
        check['evidence_source'] = ('historical' if historical else 'recorded') if refs else 'unavailable'
    return node
