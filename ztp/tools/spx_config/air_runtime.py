"""AIR SDK and SSH adapters. All mutations address one recorded simulation ID."""
import io
import copy
import json
import os
import re
import shlex
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
from datetime import datetime, timedelta, timezone
from itertools import islice

from .web_identity import AccessError, IdentityStore
from .air_apply import apply_node, transport_failure
from .air_checks import inspect_node
from .air_evidence import associate_commands
from .air_network import AIR_OOB
from .air_ports import breakout_group, breakout_matches, resolve_inventory


def iso_time(value):
    return value.isoformat() if hasattr(value, 'isoformat') else str(value) if value else None


def connection_id(interface):
    value = interface.connection
    return str(getattr(value, 'id', value)) if value else None


def planned_nics(manifest):
    """Only newly planned LACP test endpoints opt into a node-wide NIC model."""
    return {name: node['advanced']['nic_model']
            for name, node in manifest['content']['nodes'].items()
            if node.get('advanced', {}).get('nic_model')}


def _check_nic(node, model):
    if (getattr(node, 'advanced', None) or {}).get('nic_model') != model:
        raise AccessError(409, f'{node.name} 的 AIR 网卡型号与方案不符，应为 {model}。已停止启动。')


def _physical_groups(spec):
    """Use the same inventory and readback checks for split and direct switch ports."""
    groups = list(spec['ports'])
    groups.extend(dict(parent=port, split=1, subports=[port]) for port in spec.get('direct', ()))
    parents = [group['parent'] for group in groups]
    if len(set(parents)) != len(parents) or any(not re.fullmatch(r'swp[1-9][0-9]*', p) for p in parents):
        raise AccessError(409, '保存方案中的物理端口重复或无效，已停止配置。')
    return groups


def _guard_port_change(name, group, siblings):
    # AIR removes all sibling links when reverting a breakout. Check both the
    # preflight inventory and the per-worker snapshot before making a change.
    parent = group['parent']
    if any(i.connection for i in siblings):
        raise AccessError(409, f'{name} / {parent} 已接线但 breakout 与方案不符，已停止配置。')
    if (any(str(i.interface_type) != 'DATA_PLANE_INTF' for i in siblings)
            or len({i.name for i in siblings}) != len(siblings)
            or (len(siblings) > 1 and any(i.name == parent for i in siblings))):
        raise AccessError(409, f'{name} / {parent} 不是有效的数据端口组，已停止配置。')
    if group['split'] == 1 and siblings and siblings[0].name == parent:
        raise AccessError(409, f'{name} / {parent} 的拆分状态与直连端口不符，已停止配置。')


def worker_limit(variable, default, maximum):
    try:
        return max(1, min(maximum, int(os.environ.get(variable, default))))
    except ValueError:
        return default


def load_private_key(content, passphrase=''):
    import paramiko
    for kind in (paramiko.Ed25519Key, paramiko.RSAKey, paramiko.ECDSAKey):
        try:
            return kind.from_private_key(io.StringIO(content), password=passphrase or None)
        except (ValueError, paramiko.SSHException):
            continue
    raise AccessError(400, 'SSH 私钥格式或口令不正确。')


class AirClient:
    def __init__(self, profile):
        self.profile = profile
        self.setup_workers = worker_limit('SPX_AIR_SETUP_WORKERS', 8, 8)
        self.api = self._new_api()

    def _new_api(self):
        try:
            from air_sdk import AirApi
        except ImportError:
            raise AccessError(503, 'AIR 运行依赖未安装，请使用 AIR Docker 镜像或安装 air 扩展。') from None
        from .air_transport import AirHTTPAdapter
        api = AirApi(api_url=self.profile['api_url'], api_key=self.profile['api_key'])
        api.client.connect_timeout = timedelta(seconds=10)
        api.client.read_timeout = timedelta(seconds=30)
        for prefix, adapter in list(api.client.adapters.items()):
            adapter.close()
            api.client.mount(prefix, AirHTTPAdapter())
        # Never follow a redirect while sending an API credential to a different host.
        api.client.max_redirects = 0
        # API keys carry their organization context. Nv-Ngc-Org is used by the
        # SDK's device-login flow; adding it here causes valid keys to get 403.
        # Check the profile's expected organization in test() instead.
        return api

    def close(self):
        self.api.client.close()

    def _organizations(self):
        organizations = [dict(id=str(o.id), name=o.name, key=getattr(o, 'ngc_org_name', '') or o.name)
                         for o in self.api.organizations.list()]
        wanted = self.profile.get('organization')
        if wanted and not any(wanted in (o['id'], o['name'], o['key']) for o in organizations):
            raise AccessError(403, '当前凭据不能访问所选 AIR 组织。')
        return organizations

    def test(self):
        organizations = self._organizations()
        images = [dict(name=i.name, id=str(i.id), includes_air_agent=i.includes_air_agent) for i in self.api.images.list()]
        return dict(organizations=organizations, images=images,
                    note='Read access verified. Create/start permissions are checked by AIR when submitted.')

    def simulations(self):
        """List only public instance metadata visible to the key; never infer a personal owner."""
        self._organizations()
        def timestamp(value):
            return value.isoformat() if hasattr(value, 'isoformat') else str(value) if value else None
        return [dict(id=str(s.id), name=s.name, state=str(s.state), owner=s.creator or '',
                     created_at=timestamp(s.created), sleep_at=timestamp(s.sleep_at),
                     expires_at=timestamp(getattr(s, 'expires_at', None)))
                for s in self.api.simulations.list()]

    def prepare_breakout(self, plan):
        """Read-only capability check before any simulation is created."""
        models = {n['model'] for n in plan['nodes'].values()}
        systems = list(self.api.systems.list())
        self.breakout_templates = {}
        for model in models:
            candidates = [s for s in systems if s.name == model and (s.labels or {}).get('model') == model]
            required = {g['split'] for n in plan['nodes'].values() if n['model'] == model for g in n['ports']}
            capable = [s for s in candidates if required <= {int(str(v).rstrip('x')) for v in (s.split_options or [])}]
            if not capable:
                raise AccessError(400, f'AIR 当前未提供 {model} 所需的 breakout 能力。')
            self.breakout_templates[model] = str(capable[0].id)

    def create(self, manifest, task_id, port_plan=None):
        if any(s.name == manifest['name'] for s in self.api.simulations.list(name=manifest['name'])):
            raise AccessError(409, 'AIR 中已有同名仿真，请修改名称。')
        marker = json.dumps({'spx_task_id': task_id})
        if port_plan:
            # Topology import on AIR Inside drops simulation metadata and creates
            # generic nodes even when labels.model is present. Create a blank lab;
            # its ID must be persisted before adding system-template nodes.
            sim = self.api.simulations.create(name=manifest['name'], metadata=marker)
            return str(sim.id)
        payload = dict(copy.deepcopy(manifest), metadata=marker)
        # The JSON topology importer and the node API have different schemas.
        # Apply the node option after recording the imported simulation ID.
        for name in planned_nics(manifest):
            definition = payload['content']['nodes'][name]
            del definition['advanced']['nic_model']
            if not definition['advanced']:
                del definition['advanced']
        for resources in payload['content'].get('oob', {}).get('nodes', {}).values():
            for field in ('cpu', 'memory', 'storage'):
                resources.pop(field, None)
        if self.profile.get('initialize_access'):
            payload['content']['instructions'] = access_instructions(payload, self.profile)
        sim = self.api.simulations.import_from_simulation_manifest(simulation_manifest=payload)
        return str(sim.id)

    def check_terminal_nics(self, simulation_id, manifest, *, new_import=False):
        """Set NICs on a fresh flat import. Later starts only check the stored plan."""
        models = planned_nics(manifest)
        sim = self.api.simulations.get(simulation_id)
        if (str(sim.id) != simulation_id or sim.name != manifest['name']
                or str(sim.state) != 'INACTIVE' or (new_import and getattr(sim, 'complete_checkpoint_count', 0))):
            raise AccessError(409, '仅可为本次新建且未启动的 AIR 实例设置网卡型号。')
        nodes, _ = resolve_inventory(list(sim.nodes.list()), manifest['content']['nodes'])
        for name in models:
            if str(nodes[name].category) in ('SWITCH', 'OOB_SWITCH', 'OOB_SERVER'):
                raise AccessError(409, f'{name} 与计划中的 AIR 测试终端不匹配。')
        for name, model in models.items():
            node = nodes[name]
            advanced = node.advanced or {}
            if new_import and advanced.get('nic_model') != model:
                try:
                    node.update(advanced=dict(advanced, nic_model=model))
                    node.refresh()
                except Exception:
                    raise AccessError(502, f'{name} 的 AIR 网卡型号设置或回读失败。实例 ID 已保留。') from None
            _check_nic(node, model)

    def _breakout_instance(self, simulation_id, manifest, task_id, bind_empty=False):
        sim = self.api.simulations.get(simulation_id)
        if str(sim.id) != simulation_id or sim.name != manifest['name']:
            raise AccessError(409, 'AIR 实例 ID 或名称与本任务不匹配，已停止 breakout 配置。')
        if str(sim.state) != 'INACTIVE':
            raise AccessError(409, 'AIR 实例尚未停止，无法配置 breakout。')
        if getattr(sim, 'complete_checkpoint_count', 0):
            raise AccessError(409, '此 AIR 实例已有启动检查点，无法作为新建 breakout 实例配置。')
        try:
            metadata = json.loads(sim.metadata or '{}')
            if not isinstance(metadata, dict):
                raise ValueError('Invalid metadata')
        except (ValueError, TypeError):
            raise AccessError(409, 'AIR 任务标记格式不正确，已停止 breakout 配置。') from None
        if bind_empty and not metadata.get('spx_task_id'):
            if list(sim.nodes.list()):
                raise AccessError(409, 'AIR 缺少任务标记且实例非空，已停止 breakout 配置。')
            # This path runs only immediately after create returns and its ID is saved.
            sim.update(metadata=json.dumps(dict(metadata, spx_task_id=task_id)))
            sim.refresh()
            try:
                metadata = json.loads(sim.metadata or '{}')
            except (ValueError, TypeError):
                metadata = {}
        if not isinstance(metadata, dict) or metadata.get('spx_task_id') != task_id:
            raise AccessError(409, 'AIR 任务标记缺失或不匹配，已停止 breakout 配置。')
        return sim

    def create_breakout_nodes(self, simulation_id, manifest, plan, task_id, resume=False):
        """Add real platform nodes after the caller has durably recorded the new ID."""
        sim = self._breakout_instance(simulation_id, manifest, task_id, bind_empty=not resume)
        actual = list(sim.nodes.list())
        if actual and not resume:
            raise AccessError(409, '新建 AIR 实例已有节点，不会重复创建或替换。')
        images = {i.name: str(i.id) for i in self.api.images.list()}
        definitions = manifest['content']['nodes']
        models = planned_nics(manifest)
        if {n['os'] for n in definitions.values()} - images.keys():
            raise AccessError(400, '所选 AIR 镜像当前不可用，请修改 Profile。')
        existing = {n.name:n for n in actual if str(n.category) not in ('OOB_SERVER','OOB_SWITCH')}
        if len({n.name for n in actual}) != len(actual) or set(existing)-set(definitions):
            raise AccessError(409, 'AIR 节点与保存的方案不匹配，已停止继续创建。')
        instructions = {}
        if resume:
            for entry in sim.node_instructions.list():
                instructions.setdefault((str(entry.node.id), entry.name), []).append(entry)
        # Validate all existing business nodes before adding anything on resume.
        for name, node in existing.items():
            definition = definitions[name]
            if name in models:
                _check_nic(node, models[name])
            if (str(node.image.id) != images[definition['os']] or
                    any(getattr(node,k) != definition[k] for k in ('cpu','memory','storage')) or
                    name in plan['nodes'] and ((node.labels or {}).get('model') != plan['nodes'][name]['model']
                                               or str(node.category) != 'SWITCH')):
                raise AccessError(409, f'{name} 的镜像、资源或平台与原方案不匹配，已停止继续创建。')
        interfaces = self._interface_inventory(existing)
        for name, ports in interfaces.items():
            node, definition = existing[name], definitions[name]
            if any(i.connection for i in ports if str(i.interface_type)=='DATA_PLANE_INTF'):
                raise AccessError(409, f'{name} 已有数据链路，不能在节点创建阶段继续。')
            if name not in plan['nodes'] and {i.name for i in ports if str(i.interface_type)=='DATA_PLANE_INTF'} - {i['name'] for i in definition['interfaces']}:
                raise AccessError(409, f'{name} 出现原方案以外的接口，已停止继续创建。')
            matches=instructions.get((str(node.id),'SPX hostname:'+name),[])
            if len(matches)>1 or any(str(i.executor)!='init' or i.data!={'hostname':name} for i in matches):
                raise AccessError(409, f'{name} 的主机名初始化指令与原方案不匹配。')
        def create_node(api, name, progress, stop):
            progress('create-node', node=name)
            if stop.is_set():
                return
            definition = definitions[name]
            fields = dict(simulation=simulation_id, name=name, image=images[definition['os']],
                **{k:definition[k] for k in ('cpu','memory','storage')})
            if name in existing:
                node = existing[name]
            elif name in plan['nodes']:
                model = plan['nodes'][name]['model']
                node = api.nodes.create_from_system_node(system_node=self.breakout_templates[model], **fields)
                required = {g['split'] for g in plan['nodes'][name]['ports']}
                if str(node.category) != 'SWITCH' or not required <= {
                        int(str(v).rstrip('x')) for v in (node.split_options or [])}:
                    raise AccessError(409, f'{name} 的 {model} 系统模板未提供所需 breakout 能力，已停止启动。')
            else:
                if name in models:
                    fields['advanced'] = dict(nic_model=models[name])
                node = api.nodes.create(**fields)
            if name not in plan['nodes']:
                current = {i.name for i in interfaces.get(name, [])}
                node_interfaces = api.interfaces if name in existing and api is not self.api else node.interfaces
                for interface in definition['interfaces']:
                    if stop.is_set():
                        return
                    if interface['name'] not in current:
                        progress('create-interface', node=name, port=interface['name'])
                        node_interfaces.create(node=str(node.id), name=interface['name'])
            if (str(node.id),'SPX hostname:'+name) not in instructions:
                progress('create-hostname-instruction', node=name)
                if stop.is_set():
                    return
                api.node_instructions.create(node=str(node.id), name='SPX hostname:'+name,
                    executor='init', data=dict(hostname=name), wait_for_network=False)
            progress(advance=1)

        self._run_setup_phase(list(definitions), len(definitions), create_node)
        self._breakout_step('enable-oob')
        if not resume or not sim.auto_oob_enabled:
            sim.enable_auto_oob(enable_dhcp=True)

    def _breakout_step(self, operation, **fields):
        self.breakout_step = dict(operation=operation, **fields)
        callback = getattr(self, 'on_breakout_progress', None)
        if callback:
            callback(dict(self.breakout_step))

    def _interface_inventory(self, nodes):
        def read_interfaces(api, name, progress, stop):
            node = nodes[name]
            progress('read-interfaces', node=name)
            interfaces = list(node.interfaces.list() if api is self.api else api.interfaces.list(node=str(node.id)))
            progress(advance=1)
            return interfaces

        names = list(nodes)
        return dict(zip(names, self._run_setup_phase(names, len(names), read_interfaces)))

    def inspect_breakout(self, simulation_id, manifest, plan, task_id):
        """Read-only preflight, also used before resuming an incomplete setup."""
        self._breakout_step('inspect-instance')
        sim = self._breakout_instance(simulation_id, manifest, task_id)
        nodes, management = resolve_inventory(list(sim.nodes.list()), manifest['content']['nodes'])
        for name, model in planned_nics(manifest).items():
            _check_nic(nodes[name], model)
        # Validate every target and every existing data port before the first edit.
        by_node = self._interface_inventory(nodes)
        endpoints = {(name,i.name):i for name,ports in by_node.items() for i in ports}
        peers = {}
        for link in manifest['content']['links']:
            left,right = [(e['node'],e['interface']) for e in link]
            if left in peers or right in peers:
                raise AccessError(409, '保存方案中存在重复的链路端口，已停止继续配置。')
            peers[left]=right;peers[right]=left
        existing_links = {}
        for key, interface in endpoints.items():
            if key[0] not in manifest['content']['nodes'] or str(interface.interface_type)!='DATA_PLANE_INTF':
                continue
            link_id=connection_id(interface)
            if not link_id:
                continue
            other=endpoints.get(peers.get(key))
            if other is None or connection_id(other)!=link_id:
                raise AccessError(409, f'{key[0]} / {key[1]} 已有与方案不符的数据链路，已停止继续配置。')
            pair = {str(interface.id), str(other.id)}
            if link_id in existing_links and pair != existing_links[link_id][1]:
                raise AccessError(409, f'{key[0]} / {key[1]} 的链路端点与方案不符。')
            existing_links[link_id] = key, pair
        if existing_links:
            # One paginated scan replaces per-link GETs when resuming a large plan.
            if len(existing_links) == 1:
                link_id = next(iter(existing_links))
                live_links = {link_id: self.api.links.get(link_id)}
            else:
                live_links = {str(link.id):link for link in sim.links.list()}
            for link_id, (key, expected_endpoints) in existing_links.items():
                live = live_links.get(link_id)
                if live is None or {str(i.id) for i in live.interfaces} != expected_endpoints:
                    raise AccessError(409, f'{key[0]} / {key[1]} 的链路端点与方案不符。')
        for name, spec in plan['nodes'].items():
            node = nodes[name]
            required = {g['split'] for g in spec['ports']}
            if (str(node.category) != 'SWITCH' or (node.labels or {}).get('model') != spec['model'] or
                    not required <= {int(str(v).rstrip('x')) for v in (node.split_options or [])}):
                raise AccessError(409, f'{name} 未解析为支持所需 breakout 的 {spec["model"]} 平台，已停止启动。')
            groups = _physical_groups(spec)
            expected = {p for g in groups for p in g['subports']}
            if any(n == name and p not in expected for n, p in peers):
                raise AccessError(409, f'{name} 的链路与保存的物理端口规划不匹配，已停止配置。')
            for group in groups:
                if not breakout_matches(by_node[name], group):
                    parent = group['parent']
                    _guard_port_change(name, group, breakout_group(by_node[name], parent))
        return nodes, management, by_node

    def _run_setup_phase(self, jobs, total, run):
        """Use a separate SDK session per worker and preserve the first failed step."""
        workers = min(getattr(self, 'setup_workers', 1), len(jobs))
        if not workers:
            return []
        completed = 0
        last_published = 0
        lock = threading.Lock()
        stop = threading.Event()
        sessions = []
        worker = threading.local()
        failure = None

        def execute(job):
            nonlocal failure
            if stop.is_set():
                return
            step = None

            def progress(operation=None, *, advance=0, **fields):
                nonlocal completed, last_published, step
                with lock:
                    completed += advance
                    if operation:
                        step = dict(operation=operation, completed=completed, total=total, **fields)
                        tick = time.monotonic()
                        if not stop.is_set() and (workers == 1 or tick - last_published >= 0.25):
                            self._breakout_step(**step)
                            last_published = tick
            try:
                if workers == 1:
                    api = self.api
                else:
                    if not hasattr(worker, 'api'):
                        worker.api = self._new_api()
                        with lock:
                            sessions.append(worker.api)
                    api = worker.api
                if not stop.is_set():
                    return run(api, job, progress, stop)
            except Exception as error:
                with lock:
                    if failure is None:
                        failure = error, step
                        stop.set()

        try:
            if workers == 1:
                results = list(map(execute, jobs))
            else:
                with ThreadPoolExecutor(max_workers=workers) as pool:
                    results = list(pool.map(execute, jobs))
        finally:
            for api in sessions:
                api.client.close()
        if failure is not None:
            error, step = failure
            if step:
                self._breakout_step(**dict(step, completed=completed))
            raise error
        return results

    def _configure_switch_ports(self, node, ports, groups, progress, stop):
        from requests.exceptions import ConnectionError, Timeout
        name = node.name
        for group in groups:
            if stop.is_set():
                return
            parent, factor = group['parent'], group['split']
            if breakout_matches(ports, group):
                progress(advance=1)
                continue
            siblings = breakout_group(ports, parent)
            operation = 'breakout' if factor > 1 else ('restore-parent' if siblings else 'create-interface')
            progress(operation, node=name, port=parent)
            _guard_port_change(name, group, siblings)
            if stop.is_set():
                return
            try:
                if factor == 1:
                    if siblings:
                        siblings[0].revert_breakout()
                    else:
                        node.interfaces.create(node=str(node.id), name=parent, split='1')
                elif siblings:
                    original = next((i for i in siblings if i.name == parent), None)
                    if original is None:
                        original = siblings[0].revert_breakout()
                    if stop.is_set():
                        return
                    original.breakout(split_count=factor)
                else:
                    # A model's port map can be sparse.
                    for port in group['subports']:
                        if stop.is_set():
                            return
                        node.interfaces.create(node=str(node.id), name=port, split=str(factor)+'x')
            except (ConnectionError, Timeout) as error:
                # A lost response requires readback, never replay the write.
                progress('read-back-breakout', node=name, port=parent)
                ports = list(node.interfaces.list())
                if not breakout_matches(ports, group):
                    raise AccessError(502, f'AIR 连接中断（{type(error).__name__}）：{name} / {parent} '
                        '回读结果尚未符合 breakout 规划。实例已保留且未启动；请继续 breakout 配置。') from None
            progress(advance=1)
        progress('verify-interfaces', node=name)
        actual = list(node.interfaces.list())
        for group in groups:
            if not breakout_matches(actual, group):
                progress('verify-interfaces', node=name, port=group['parent'])
                observed = ', '.join(f'{i.name}(split={i.split})'
                    for i in breakout_group(actual, group['parent'])[:9]) or '无接口'
                raise AccessError(409, f'{name} 的 breakout 结果与源规划不匹配，已停止启动。'
                    f' {group["parent"]} 预期 {group["split"]}x：'+', '.join(group['subports'])+
                    '；实际：'+observed+'。')
        return actual

    def configure_breakout(self, simulation_id, manifest, plan, task_id):
        """Provision ports only in this recorded, inactive lab."""
        nodes, management, by_node = self.inspect_breakout(simulation_id, manifest, plan, task_id)
        switches = list(plan['nodes'])
        layouts = {name: _physical_groups(plan['nodes'][name]) for name in switches}

        def configure_switch(api, name, progress, stop):
            node, ports = nodes[name], by_node[name]
            groups = layouts[name]
            if all(breakout_matches(ports, group) for group in groups):
                progress('verify-interfaces', node=name, advance=len(groups))
                return ports
            if api is not self.api:
                progress('read-interfaces', node=name)
                node = api.nodes.get(str(node.id))
                ports = list(node.interfaces.list())
            return self._configure_switch_ports(node, ports, groups, progress, stop)

        total = sum(map(len, layouts.values()))
        configured = self._run_setup_phase(switches, total, configure_switch)
        by_node.update(zip(switches, configured))
        endpoints = {(name, i.name): i for name, interfaces in by_node.items() for i in interfaces}
        links = manifest['content']['links']
        for link in links:
            for endpoint in link:
                name, port = endpoint['node'], endpoint['interface']
                interface = endpoints.get((name, port))
                if (name not in manifest['content']['nodes'] or port == 'eth0' or interface is None
                        or str(interface.interface_type) != 'DATA_PLANE_INTF'):
                    raise AccessError(409, f'{name} / {port} 缺少规划中的数据接口，已停止接线。')

        def connect(api, link, progress, stop):
            progress('create-link', endpoints=link)
            left, right = (endpoints[e['node'], e['interface']] for e in link)
            if not connection_id(left) and not stop.is_set():
                api.links.create(interfaces=[str(left.id), str(right.id)])
            progress(advance=1)

        self._run_setup_phase(links, len(links), connect)
        # Keep AIR-managed OOB template resources, including for old bundles.
        # Their 2-vCPU/4-GiB override can under-size the 256-port OOB switch.
        sim = self.api.simulations.get(simulation_id) if manifest['content'].get('services') or self.profile.get('initialize_access') else None
        services = list(sim.services.list()) if manifest['content'].get('services') else []
        for service in manifest['content'].get('services', []):
            self._breakout_step('create-service', node=service['node'])
            target = management[service['node']][0] if service['node'] in management else nodes[service['node']]
            interface = endpoints.get((target.name, service['interface']))
            if interface is None:
                raise AccessError(409, 'AIR OOB 管理接口尚未就绪，已停止启动。')
            matches=[s for s in services if s.name==service['name']]
            if matches:
                if len(matches)!=1 or str(matches[0].interface.id)!=str(interface.id) or matches[0].node_port!=service['node_port'] or str(matches[0].service_type)!=service['service_type']:
                    raise AccessError(409, f'{service["name"]} 管理入口与保存方案不匹配。')
                continue
            self.api.services.create(interface=str(interface.id),
                **{k:v for k,v in service.items() if k not in ('node','interface')})
        if self.profile.get('initialize_access'):
            import hashlib
            instructions={}
            for entry in sim.node_instructions.list():
                instructions.setdefault((str(entry.node.id),entry.name), []).append(entry)
            journal=getattr(self,'setup_journal',{})
            journal_lock=threading.Lock()

            def fingerprint(executor,data,wait):
                return hashlib.sha256(json.dumps(dict(executor=str(executor),data=data,wait_for_network=wait),sort_keys=True).encode()).hexdigest()

            pending=[]
            for instruction in access_instructions(manifest, self.profile):
                target = management[instruction['node']][0] if instruction['node'] in management else nodes[instruction['node']]
                target_id=str(target.id)
                key=target_id+':'+instruction['name']
                matches=instructions.get((target_id,instruction['name']),[])
                if matches:
                    if len(matches)!=1 or key not in journal or fingerprint(matches[0].executor,matches[0].data,matches[0].wait_for_network)!=journal[key]:
                        self._breakout_step('create-access-instruction', node=instruction['node'])
                        raise AccessError(409, f'{instruction["node"]} 的登录初始化指令与保存的提交记录不匹配，已停止继续配置。')
                    continue
                pending.append((target_id,key,instruction))

            def initialize(api, job, progress, stop):
                target_id,key,instruction=job
                progress('create-access-instruction', node=instruction['node'])
                with journal_lock:
                    if stop.is_set():
                        return
                    journal[key]=fingerprint(instruction['executor'],instruction['data'],instruction['wait_for_network'])
                    self.setup_journal=journal
                    callback=getattr(self,'on_setup_journal',None)
                    if callback:
                        callback(dict(journal))
                if not stop.is_set():
                    api.node_instructions.create(**dict(instruction, node=target_id))
                    progress(advance=1)

            self._run_setup_phase(pending, len(pending), initialize)
        return dict(complete=True, switches=len(plan['nodes']),
            physical_ports=total,
            links=len(manifest['content']['links']),actual_nodes=len(nodes),
            oob_nodes=[dict(name=n.name,role=str(n.category)) for group in management.values() for n in group])

    def snapshot(self, simulation_id):
        sim = self.api.simulations.get(simulation_id)
        nodes = [dict(id=str(n.id), name=n.name, state=str(n.state),
                      category=getattr(n,'category',''),
                      management_interfaces=n.management_interfaces or {}) for n in sim.nodes.list()]
        services = [dict(id=str(s.id), name=s.name, worker_fqdn=s.worker_fqdn,
                         worker_port=s.worker_port, node_port=s.node_port) for s in sim.services.list()]
        names = {n['id']:n['name'] for n in nodes}
        management = {n['id'] for n in nodes if n['category'] in ('OOB_SERVER','OOB_SWITCH')}
        instructions = [dict(id=str(i.id),name=i.name,state=str(i.state),node=names.get(str(i.node.id),''),
                             node_id=str(i.node.id),created=iso_time(getattr(i,'created',None)))
                        for i in sim.node_instructions.list()]
        # AIR regenerates its bootstrap instructions on a node restart. Earlier
        # CANCELLED/FAILED attempts remain history, not the current readiness gate.
        bootstrap = {}
        for i in sorted(instructions,key=lambda i:(i['created'] or '',i['id'])):
            if i['node_id'] in management and not i['name'].startswith('SPX access:'):
                bootstrap[(i['node_id'],i['name'])]=i
        return dict(id=str(sim.id), name=sim.name, state=str(sim.state), creator=sim.creator,
                    sleep_at=iso_time(sim.sleep_at), expires_at=iso_time(getattr(sim, 'expires_at', None)),
                    nodes=nodes, services=services,
                    access_instructions=[i for i in instructions if i['name'].startswith('SPX access:')],
                    management_instructions=list(bootstrap.values()))

    def start(self, simulation_id):
        self.api.simulations.get(simulation_id).start()

    def startup_errors(self, simulation_id, since):
        """Read bounded, current-attempt errors; a successful start PATCH can still be refused."""
        cutoff = datetime.fromisoformat(since.replace('Z', '+00:00'))
        if cutoff.tzinfo is None:
            cutoff = cutoff.replace(tzinfo=timezone.utc)
        errors = []
        sim = self.api.simulations.get(simulation_id)
        for entry in islice(sim.list_history(limit=100), 100):
            if str(entry.get('severity', '')).upper() not in ('ERROR', 'CRITICAL', 'FATAL'):
                continue
            created = iso_time(entry.get('created'))
            try:
                stamp = datetime.fromisoformat((created or '').replace('Z', '+00:00'))
            except ValueError:
                continue
            if (stamp if stamp.tzinfo else stamp.replace(tzinfo=timezone.utc)) < cutoff:
                continue
            description = str(entry.get('description') or '')
            for field in IdentityStore.SECRET_FIELDS:
                if self.profile.get(field):
                    description = description.replace(self.profile[field], '[REDACTED]')
            description = ' '.join(description.split())[:1200]
            if description:
                errors.append(dict(created=created, severity=str(entry['severity']), description=description))
            if len(errors) == 5:
                break
        return errors

    def stop(self, simulation_id):
        self.api.simulations.get(simulation_id).shutdown(create_checkpoint=True)

    def extend(self, simulation_id, sleep_at):
        self.api.simulations.get(simulation_id).set_sleep_time(sleep_at)

    def delete(self, simulation_id):
        self.api.simulations.get(simulation_id).delete()


def access_instructions(manifest, profile):
    """Initialize only newly imported lab nodes; never store credential hashes in bundles."""
    from passlib.hash import sha512_crypt
    public_key = ''
    if profile.get('ssh_private_key'):
        key = load_private_key(profile['ssh_private_key'], profile.get('ssh_passphrase'))
        public_key = key.get_name() + ' ' + key.get_base64() + ' spx-air'
    nodes = manifest['content']['nodes']
    instructions = []
    for name in [*nodes, 'oob-mgmt-server']:
        role = 'oob' if name == 'oob-mgmt-server' else 'switch' if nodes[name]['os'] == profile['switch_image'] else 'host'
        username = profile[role + '_username']
        user = shlex.quote(username)
        commands = ['set -eu', f'id {user} >/dev/null',
            f'home_dir=$(getent passwd {user} | cut -d: -f6)',
            f'group_name=$(id -gn {user})',
            f'chage -d "$(date +%F)" {user}']
        password = profile.get(role + '_password')
        if password:
            hashed = sha512_crypt.using(rounds=5000, salt_size=16).hash(password)
            commands.append(f'usermod --password {shlex.quote(hashed)} {user}')
        if public_key:
            commands.extend([f'install -d -m 700 -o {user} -g "$group_name" "$home_dir/.ssh"',
                f"printf '%s\\n' {shlex.quote(public_key)} >> \"$home_dir/.ssh/authorized_keys\"",
                f'chown {user}:"$group_name" "$home_dir/.ssh/authorized_keys"',
                'chmod 600 "$home_dir/.ssh/authorized_keys"'])
        sudo_rule = f'{username} ALL=(ALL) NOPASSWD:ALL'
        commands.extend([f"printf '%s\\n' {shlex.quote(sudo_rule)} > /etc/sudoers.d/90-spx-air",
                         'chmod 440 /etc/sudoers.d/90-spx-air'])
        instructions.append(dict(node=name, name='SPX access:' + name, executor='shell',wait_for_network=False,
                                  data=dict(commands=['\n'.join(commands)])))
    return instructions


class LabSSH:
    """Per-lab TOFU host-key database; subsequent key changes are rejected."""
    key_lock = threading.Lock()

    def __init__(self, profile, snapshot, directory, expected):
        import paramiko
        self.paramiko = paramiko
        self.profile = profile
        self.directory = directory
        self.expected = expected
        self.ssh_workers = worker_limit('SPX_AIR_SSH_WORKERS', 8, 16)
        self.nodes = {n['name']: n for n in snapshot['nodes']}
        services = [s for s in snapshot['services'] if s['node_port'] == 22 and s['worker_fqdn'] and s['worker_port']]
        if not services:
            raise AccessError(409, 'AIR SSH 管理入口尚未就绪。')
        service = services[0]
        host = service['worker_fqdn']
        # AIR-controlled worker destinations only; no arbitrary user-supplied SSH hosts.
        if not host.endswith(('.dsx-air.nvidia.com', '.air.nvidia.com')):
            raise AccessError(400, 'AIR 返回了未允许的 SSH Worker 地址。')
        self.key = load_private_key(profile['ssh_private_key'], profile.get('ssh_passphrase')) if profile.get('ssh_private_key') else None
        self.oob_address = (host, int(service['worker_port']))
        self.jump_lock = threading.Lock()
        self.worker_transport = threading.local()
        self.jump = self._open_jump()

    def _open_jump(self):
        host, port = self.oob_address
        jump = self.client()
        try:
            jump.connect(host, port=port, username=self.profile['oob_username'],
                password=self.profile.get('oob_password') or None, pkey=self.key, look_for_keys=False,
                allow_agent=False, timeout=12, auth_timeout=12, banner_timeout=12)
            jump.get_transport().set_keepalive(15)
        except Exception:
            with suppress(Exception):
                jump.close()
            raise
        return jump

    def _jump_transport(self):
        worker = getattr(self.worker_transport, 'session', None)
        if worker is not None:
            jump = worker.get('jump')
            transport = jump.get_transport() if jump is not None else None
            if transport is None or not transport.is_active():
                if jump is not None:
                    with suppress(Exception):
                        jump.close()
                worker['jump'] = self._open_jump()
                transport = worker['jump'].get_transport()
            return transport
        with self.jump_lock:
            transport = self.jump.get_transport()
            if transport is None or not transport.is_active():
                with suppress(Exception):
                    self.jump.close()
                self.jump = self._open_jump()
                transport = self.jump.get_transport()
            return transport

    def client(self):
        paramiko, directory = self.paramiko, self.directory
        filename = directory / 'known_hosts'
        class RememberKey(paramiko.MissingHostKeyPolicy):
            def missing_host_key(policy, client, hostname, key):
                with LabSSH.key_lock:
                    keys = paramiko.HostKeys(str(filename)) if filename.exists() else paramiko.HostKeys()
                    existing = keys.lookup(hostname)
                    if existing and key.get_name() in existing and existing[key.get_name()] != key:
                        raise AccessError(409, 'SSH host key changed')
                    keys.add(hostname, key.get_name(), key)
                    fd, temporary = tempfile.mkstemp(prefix='.known_hosts-', dir=directory)
                    os.close(fd)
                    try:
                        keys.save(temporary)
                        os.replace(temporary, filename)
                    finally:
                        with suppress(FileNotFoundError):
                            os.unlink(temporary)
                    client.get_host_keys().add(hostname, key.get_name(), key)
        client = paramiko.SSHClient()
        try:
            with LabSSH.key_lock:
                if filename.exists():
                    client.load_host_keys(str(filename))
            client.set_missing_host_key_policy(RememberKey())
        except Exception:
            client.close()
            raise
        return client

    def connect(self, name):
        import ipaddress
        if name not in self.expected or name not in self.nodes:
            raise AccessError(400, '目标节点不在本次 AIR 仿真中。')
        ip = self.nodes[name]['management_interfaces'].get('eth0', {}).get('ip')
        address = ipaddress.ip_address(ip)
        if address not in AIR_OOB:
            raise AccessError(400, 'AIR 管理地址不在预期 OOB 网段。')
        role = 'host' if self.expected[name]['role'] == 'host' else 'switch'
        transport = self._jump_transport()
        try:
            channel = transport.open_channel('direct-tcpip', (ip, 22), ('127.0.0.1', 0), timeout=12)
        except (self.paramiko.SSHException, EOFError, OSError):
            if transport.is_active():
                raise
            channel = self._jump_transport().open_channel('direct-tcpip', (ip, 22), ('127.0.0.1', 0), timeout=12)
        client = None
        try:
            client = self.client()
            client.connect(ip, sock=channel, username=self.profile[role + '_username'],
                password=self.profile.get(role + '_password') or None, pkey=self.key,
                look_for_keys=False, allow_agent=False, timeout=12, auth_timeout=12, banner_timeout=12)
            return client
        except Exception:
            if client is not None:
                with suppress(Exception):
                    client.close()
            with suppress(Exception):
                channel.close()
            raise

    @staticmethod
    def execute(client, command, timeout=60):
        """Drain stdout/stderr concurrently; bound time and captured output."""
        _, stdout, stderr = client.exec_command(command, timeout=timeout)
        channel = stdout.channel
        chunks, errors = bytearray(), bytearray()
        deadline = time.monotonic() + timeout
        while True:
            if channel.recv_ready():
                chunks.extend(channel.recv(65536))
            if channel.recv_stderr_ready():
                errors.extend(channel.recv_stderr(65536))
            if len(chunks) + len(errors) > 8 * 1024 * 1024:
                channel.close()
                raise AccessError(502, '节点输出超过允许大小。')
            # The server can send exit status before the final output and EOF.
            if ((channel.closed or channel.eof_received) and channel.exit_status_ready()
                    and not channel.recv_ready() and not channel.recv_stderr_ready()):
                break
            if time.monotonic() > deadline:
                channel.close()
                raise TimeoutError('SSH command timed out')
            time.sleep(.02)
        exit_code = channel.recv_exit_status()
        if exit_code == -1:
            raise EOFError('SSH command closed before receiving an exit status')
        return dict(exit=exit_code, stdout=chunks.decode(errors='replace'),
                    stderr=errors.decode(errors='replace'))

    def _map_nodes(self, run):
        # Each worker owns one OOB transport, so a broken jump affects only its current node.
        sessions = []
        lock = threading.Lock()
        def start_worker():
            session = {}
            self.worker_transport.session = session
            with lock:
                sessions.append(session)

        if not hasattr(self, 'worker_transport'):
            self.worker_transport = threading.local()
        try:
            with ThreadPoolExecutor(max_workers=getattr(self, 'ssh_workers', 4),
                                    initializer=start_worker) as pool:
                return list(pool.map(run, self.expected))
        finally:
            for session in sessions:
                if session.get('jump') is not None:
                    with suppress(Exception):
                        session['jump'].close()

    def apply(self, files, notify):
        def one(name):
            prefix = 'hosts/' if self.expected[name]['role'] == 'host' else 'nv-set/'
            path = prefix + name + '.sh'
            if path in files:
                result = apply_node(self, name, files[path], getattr(self, 'apply_units', {}).get(name), notify)
            else:
                result = dict(node=name, passed=False, exit=None, stage='bundle',
                              error_detail='AIR bundle is missing the node script.')
            if not result['passed']:
                notify(result)
            return result

        result = self._map_nodes(one)
        return dict(nodes=result, all_passed=all(r['passed'] for r in result))

    def verify(self, host_links):
        control = bool(self.expected) and all(n.get('network_mode') == 'control' for n in self.expected.values())
        if control:
            from .air_control_checks import OUT_OF_SCOPE, inspect_control

        def one(name):
            expected = self.expected[name]
            result = dict(node=name, role=expected['role'], checks=[], commands=[])
            if control:
                result['network_mode'] = 'control'
            started = time.monotonic()
            client = None
            stage = 'ssh'
            def execute(command, timeout=60):
                nonlocal client
                stamp = time.monotonic()
                entry = dict(id=f'cmd-{len(result["commands"])+1}', command=command, at=datetime.now(timezone.utc).isoformat())
                result['commands'].append(entry)
                try:
                    try:
                        output = self.execute(client, command, timeout)
                    except Exception as error:
                        if not transport_failure(error):
                            raise
                        with suppress(Exception):
                            client.close()
                        client = None
                        entry['ssh_retry'] = type(error).__name__
                        client = self.connect(name)
                        output = self.execute(client, command, timeout)
                    entry['exit'] = output['exit']
                    for stream in ('stdout', 'stderr'):
                        data = output.get(stream, '').encode()
                        entry[stream] = data[:65536].decode(errors='replace')
                        entry[stream + '_truncated'] = len(data) > 65536
                    return output
                except Exception as error:
                    entry['error'] = type(error).__name__ + ': ' + str(error)[:1024]
                    raise
                finally:
                    entry['duration_ms'] = round((time.monotonic() - stamp) * 1000)
            try:
                try:
                    client = self.connect(name)
                except Exception as error:
                    if not transport_failure(error):
                        raise
                    client = self.connect(name)
                def query(command, check):
                    nonlocal stage
                    stage = check
                    r = execute(command)
                    if r['exit']:
                        raise AccessError(502, '验证命令执行失败。')
                    return json.loads(r['stdout'])
                if control:
                    stage = 'control_checks'
                    inspect_control(expected, execute, result)
                elif expected['role'] != 'host':
                    peers = query('nv show vrf default router bgp neighbor -o json', 'bgp')
                    wanted = expected['peers']
                    overlay = expected.get('overlay_peers', [])
                    def neighbor(address, observed):
                        meta = expected.get('peer_details', {}).get(address, {})
                        return dict(address=address, peer=meta.get('node'), interface=meta.get('interface'),
                            peer_interface=meta.get('peer_interface'), remote_as=observed.get('remote-as', meta.get('asn')),
                            description=observed.get('description', ''), peer_group=observed.get('peer-group', ''),
                            kind='overlay' if address in overlay else 'underlay')
                    up = [ip for ip in wanted if peers.get(ip, {}).get('session-state') == 'established']
                    neighbors = [dict(neighbor(ip, peers.get(ip, {})), expected=ip in wanted,
                        state=peers.get(ip, {}).get('session-state', 'missing'),
                        passed=ip in wanted and peers.get(ip, {}).get('session-state') == 'established')
                        for ip in sorted(set(wanted) | set(peers))]
                    result['checks'].append(dict(check='bgp', expected=len(wanted), up=len(up),
                        passed=len(up) == len(wanted) and set(peers) == set(wanted), neighbors=neighbors))
                    if overlay:
                        negotiated = [ip for ip in overlay if ip in up and
                            'l2vpn-evpn' in peers[ip].get('address-family', {})]
                        result['checks'].append(dict(check='evpn_sessions', expected=len(overlay), up=len(negotiated),
                            passed=len(negotiated) == len(overlay), neighbors=[dict(neighbor(ip, peers.get(ip, {})),
                                state=peers.get(ip, {}).get('session-state', 'missing'),
                                negotiated=ip in negotiated, passed=ip in negotiated,
                                families=sorted(peers.get(ip, {}).get('address-family', {}))) for ip in overlay]))
                    bfd = query('nv show vrf default router bfd peers -o json', 'bfd')
                    expected_bfd = expected['bfd_peers']
                    actual_up = {p.get('peer', p.get('peer-address', k)) for k, p in bfd.items() if p.get('state') == 'up'}
                    states = [p.get('state') == 'up' for p in bfd.values()]
                    bfd_ok = set(expected_bfd) == actual_up and len(bfd) == len(expected_bfd)
                    bfd_neighbors = []
                    for ip in sorted(set(expected_bfd) | {p.get('peer', p.get('peer-address', k)) for k,p in bfd.items()}):
                        matches = [p for k,p in bfd.items() if p.get('peer', p.get('peer-address', k)) == ip]
                        for p in matches or [{}]:
                            bfd_neighbors.append(dict(neighbor(ip, p), expected=ip in expected_bfd,
                                state=p.get('state', 'missing'), duplicate=len(matches)>1,
                                passed=ip in expected_bfd and p.get('state')=='up' and len(matches)==1))
                    result['checks'].append(dict(check='bfd', expected=len(expected_bfd), up=sum(states),
                                                passed=bfd_ok, neighbors=bfd_neighbors))
                    if overlay:
                        evpn = query("sudo -n vtysh -c 'show bgp l2vpn evpn route json'", 'evpn_table')
                        from .air_routes import inspect_evpn
                        inspect_evpn(name, self.expected, host_links, evpn, execute, result)
                    else:
                        result['checks'].append(dict(check='evpn_table', skipped=True, reason='underlay_only'))
                else:
                    interfaces = query('ip -j -4 address show', 'host_interfaces')
                    routes = query('ip -j -4 route show table main', 'host_routes')
                    stage = 'host_address_routes_mtu'
                    from ipaddress import ip_interface, ip_network
                    actual_routes = {(r.get('dst'), r.get('gateway'), r.get('dev')) for r in routes}
                    for item in expected['addresses']:
                        ip = ip_interface(item['address'])
                        actual = next((i for i in interfaces if i['ifname']==item['interface']), {})
                        address_ok = any(a.get('local') == str(ip.ip) and a.get('prefixlen') == 31 for a in actual.get('addr_info', []))
                        routes_detail = [dict(prefix=str(ip_network(f'{ip.ip}/{p}', strict=False)), gateway=item['gateway'],
                            interface=item['interface'], passed=(str(ip_network(f'{ip.ip}/{p}', strict=False)), item['gateway'], item['interface']) in actual_routes)
                            for p in (18, 16)]
                        route_ok = all(r['passed'] for r in routes_detail)
                        mtu_ok = actual.get('mtu') == 9000
                        result['checks'].append(dict(check='host_address_routes_mtu', interface=item['interface'],
                            address=item['address'], actual_addresses=[str(a.get('local', ''))+'/'+str(a.get('prefixlen', '')) for a in actual.get('addr_info', [])],
                            mtu=actual.get('mtu'), expected_mtu=9000, address_ok=address_ok, routes_ok=route_ok,
                            mtu_ok=mtu_ok, routes=routes_detail, passed=address_ok and route_ok and mtu_ok))
                    multi = bool(expected.get('bonds'))
                    if multi:
                        from .air_bond_checks import bond_checks
                        links = query('ip -j -d link show', 'host_bond')
                        result['checks'].extend(bond_checks(expected, links, interfaces))
                    def read_counters():
                        # Missing counter support is diagnostic, not a connectivity failure.
                        try:
                            output = execute('ip -j -s link show', 20)
                            if output['exit']:
                                return []
                            data = json.loads(output['stdout'])
                            return data if isinstance(data,list) else []
                        except Exception:
                            return []
                    before = read_counters() if multi else []
                    sources = {r.get('air_l3_port', r['air_host_port']):r for r in host_links if r['host'] == name}
                    for source_port,src in sources.items():
                        same = [r for r in host_links if r['host'] != name and r['rail_id'] == src['rail_id']]
                        # Cover same-SU and cross-SU before adding a cross-Rail probe.
                        targets = []
                        for scope,predicate in (('same_su',lambda r: r['su_id'] == src['su_id']), ('cross_su',lambda r: r['su_id'] != src['su_id'])):
                            match = next((r for r in same if predicate(r)), None)
                            if match:
                                targets.append((scope,match))
                        cross = next((r for r in host_links if r['host'] != name and r['rail_id'] != src['rail_id']), None)
                        if cross:
                            targets.append(('cross_rail',cross))
                        for scope,dst in targets:
                            target = str(ip_interface(dst['host_ip']).ip)
                            options = f'-c {max(8,2*len(expected["bonds"][0]["members"]))} -i 0.1 -W 2 -w 6' if multi else '-c 2 -W 2'
                            command = f"ping -n -M do -s 8972 -I {shlex.quote(source_port)} {options} {shlex.quote(target)}"
                            stage = 'jumbo_ping'
                            probe = execute(command, 12)
                            stats = re.search(r'(\d+) packets transmitted,\s*(\d+)(?: packets)? received,.*?([\d.]+)% packet loss', probe['stdout'])
                            rtt = re.search(r'(?:rtt|round-trip).*?=\s*([\d.]+)/([\d.]+)/([\d.]+)', probe['stdout'])
                            observed_source = re.search(r'\bfrom\s+(\d+(?:\.\d+){3})\b', probe['stdout'])
                            result['checks'].append(dict(check='jumbo_ping', interface=source_port,
                                source=name, source_address=observed_source.group(1) if observed_source else str(ip_interface(src['host_ip']).ip),
                                source_su=src['su_id'], source_rail=src['rail_id'], target_su=dst['su_id'], target_rail=dst['rail_id'],
                                target=dst['host'], target_interface=dst.get('air_l3_port',dst['air_host_port']), address=target, scope=scope,
                                payload_bytes=8972, ipv4_packet_bytes=9000, exit=probe['exit'],
                                transmitted=int(stats.group(1)) if stats else None, received=int(stats.group(2)) if stats else None,
                                loss_percent=float(stats.group(3)) if stats else None, rtt_avg_ms=float(rtt.group(2)) if rtt else None,
                                passed=probe['exit'] == 0))
                    if multi:
                        from .air_bond_checks import counter_observation
                        observation = counter_observation(expected, before, read_counters())
                        if not before or any(r['tx_packets'] is None or r['rx_packets'] is None for r in observation['counters']):
                            observation.update(status='error',passed=False)
                        result['checks'].append(observation)
                    result['connectivity_skipped'] = not any(c['check'] == 'jumbo_ping' for c in result['checks'])
                if expected.get('static_neighbors'):
                    from .air_bond_checks import neighbor_check
                    result['checks'].append(neighbor_check(expected,query('ip -j -4 neigh show', 'static_neighbors')))
                checks = [c for c in result['checks'] if not c.get('skipped') and not c.get('informational')]
                result['passed'] = bool(checks) and all(c['passed'] for c in checks)
            except Exception as error:
                result.update(passed=False, error=type(error).__name__, error_check=stage, error_detail=str(error)[:1024])
                result['checks'].append(dict(check=stage,passed=False,error=type(error).__name__,
                    error_detail=str(error)[:1024],command_refs=[result['commands'][-1]['id']] if result['commands'] else []))
            finally:
                if client:
                    # Keep collecting evidence after a failed validation or invalid JSON.
                    try:
                        if not control:
                            inspect_node(expected, execute, result, self.expected)
                    except Exception as error:
                        result['evidence_error'] = type(error).__name__ + ': ' + str(error)[:512]
                        result['checks'].append(dict(check='ra_checks',passed=False,error=result['evidence_error']))
                    checks = [c for c in result['checks'] if not c.get('skipped') and not c.get('informational')]
                    result['passed'] = result.get('passed',False) and all(c['passed'] for c in checks)
                    if client is not None:
                        with suppress(Exception):
                            client.close()
                result['duration_ms'] = round((time.monotonic() - started) * 1000)
            return associate_commands(result)
        results = self._map_nodes(one)
        return dict(nodes=results, all_passed=all(r['passed'] for r in results),
                    skipped=OUT_OF_SCOPE if control else ['ASIC/RoCE/PFC/AR/W-ECMP hardware forwarding and performance (Cumulus VX)',
                             'Hardware histogram/buffer/packet telemetry (Cumulus VX)',
                             'DOCA/RDMA/NCCL/GPU and cross-plane XPlane failover (Ubuntu simulation)'])

    def close(self):
        self.jump.close()
