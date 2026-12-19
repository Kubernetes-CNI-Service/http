"""Compare and overlay Control endpoint routes without rewriting the frozen AIR bundle."""
import hashlib
import json
from dataclasses import dataclass

import yaml

from .air_apply import application_plan
from .air_terminal_host import build_terminal_config, normalize_route_policy
from .web_identity import AccessError


def _original_routes(bundle, terminal):
    """Plans made before route policies existed only recorded routes in Netplan."""
    if 'routes' in terminal:
        return terminal['routes']
    filename = bundle / 'hosts-netplan' / (terminal['hostname'] + '.yaml')
    section = 'bonds' if terminal['interface'] == 'bond0' else 'ethernets'
    network = yaml.safe_load(filename.read_text())['network']
    return network[section][terminal['interface']].get('routes', [])


def _route_set(routes):
    return {(route['to'], route['via']) for route in routes}


@dataclass
class TerminalChanges:
    preview: dict
    overrides: dict
    scripts: dict

    def checkpoint(self, expected, previous):
        # Resume a unit whose result was lost, never replay a successful endpoint.
        targets = {row['node']: expected[row['node']] for row in self.preview['nodes'] if row['changed']}
        prior = dict(pending=previous.get('pending', {}),
                     nodes=[n for n in previous.get('nodes', []) if not n['passed']])
        plan = application_plan(targets, self.scripts, prior, 'resume')
        return dict(plan, route_policy=self.preview['route_policy'], changed=len(targets))


def terminal_changes(task, bundle, policy, revision):
    """Build a server-side diff. Neither hostnames nor next hops come from the request."""
    if task['report'].get('network_mode') != 'control' or not task['report'].get('terminals'):
        raise AccessError(409, '此操作仅适用于包含测试终端的 Control 仿真。')
    policy = normalize_route_policy(policy)
    application = task.get('application') or {}
    if application and not application.get('complete'):
        raise AccessError(409, '下发中断，请先继续上次下发。')
    prior = task.get('terminal_update') or {}
    retry = set(prior.get('pending', {}))
    retry.update(n['node'] for n in prior.get('nodes', []) if not n['passed'])
    retry.update(n['node'] for n in application.get('nodes', []) if not n['passed'])
    # An endpoint can lose a route after the last successful deployment. A newer
    # verification that observed this drift should allow it to be repaired.
    if task.get('verification_result_run_id') != prior.get('previous_verification'):
        for node in (task.get('verification') or {}).get('nodes', []):
            if any(c['check'] in ('control_route', 'control_route_removed') and c.get('passed') is False
                   for c in node.get('checks', [])):
                retry.add(node['node'])
    rows, scripts, overrides = [], {}, {}
    try:
        expected = json.loads((bundle / 'expected.json').read_text())
        for name, item in sorted(expected.items()):
            if 'terminal' not in item:
                continue
            terminal = item['terminal']
            if (item['role'] != 'host' or item.get('network_mode') != 'control'
                    or name != terminal['hostname']):
                raise ValueError
            routes, _, script = build_terminal_config(terminal, policy)
            current = task.get('terminal_overrides', {}).get(name)
            old = current['routes'] if current else _original_routes(bundle, terminal)
            changed = name in retry or _route_set(old) != _route_set(routes)
            rows.append(dict(node=name, interface=terminal['interface'], gateway=terminal['gateway'],
                             previous_routes=old, routes=routes, changed=changed))
            if changed:
                scripts[f'hosts/{name}.sh'] = script
            removed = set((current or {}).get('removed_routes', []))
            removed.update(r['to'] for r in old)
            removed.difference_update(r['to'] for r in routes)
            override = dict(routes=routes, removed_routes=sorted(removed))
            # If the original script is still correct, keep it byte-for-byte.
            if changed or (current and 'route_policy' in current):
                override['route_policy'] = policy
            overrides[name] = override
        if set(overrides) != {t['hostname'] for t in task['report']['terminals']}:
            raise ValueError
    except AccessError:
        raise
    except (OSError, KeyError, TypeError, ValueError, yaml.YAMLError):
        raise AccessError(409, '无法核对原方案的测试终端配置，请检查已保存的 AIR 文件。') from None
    preview = dict(route_policy=policy, nodes=rows, changed=len(scripts))
    # Bind confirmation to this instance, profile, recorded state and exact scripts.
    data = [task['id'], task['simulation_id'], task['report']['digest'], revision,
            prior.get('id'), preview, scripts]
    preview['digest'] = hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()
    return TerminalChanges(preview, overrides, scripts)


def apply_terminal_overrides(expected, overrides, files=None):
    """Use the successfully applied routes for future validation and full reapplication."""
    for name, override in overrides.items():
        terminal = expected[name]['terminal']
        terminal.update(routes=override['routes'], removed_routes=override['removed_routes'])
        if files is not None and 'route_policy' in override:
            routes, _, script = build_terminal_config(terminal, override['route_policy'])
            if routes != override['routes']:
                raise AccessError(409, '测试终端路由已变化，请重新预览。')
            files[f'hosts/{name}.sh'] = script
