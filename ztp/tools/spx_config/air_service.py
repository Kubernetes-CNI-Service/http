"""Durable AIR preparation and bounded execution queue, independent of generation."""
import copy
import hashlib
import json
import shutil
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zipfile import ZipFile, ZIP_DEFLATED

from .air_runtime import AirClient, LabSSH, planned_nics
from .air_checks import applied_document
from .air_apply import application_plan
from .air_shell import ShellSessions
from .air_topology import build_lab, catalog
from .air_control import build_control_lab, control_catalog
from .air_terminal_update import apply_terminal_overrides, terminal_changes
from .air_control_mlag import bind_mlag_backups, inject_mlag_backups, mlag_retry_delay
from .air_verification import VerificationLogs, redact
from .target import RA_24
from .web_identity import AccessError


def now():
    return datetime.now(timezone.utc).isoformat()


ACTIVE = {'queued', 'checking', 'creating', 'starting', 'booting', 'connecting', 'applying', 'verifying'}


def initialization_progress(snapshot, manifest):
    required = {'SPX access:' + n for n in manifest['content']['nodes']} | {'SPX access:oob-mgmt-server'}
    instructions = snapshot.get('access_instructions', [])
    nodes = []
    for name in sorted(required):
        states = sorted({i['state'] for i in instructions if i['name']==name})
        nodes.append(dict(name=name,state=', '.join(states) if states else 'MISSING'))
    management = [{k:i[k] for k in ('name','state','node') if k in i}
                  for i in snapshot.get('management_instructions', [])]
    failed = {'FAILED','ERROR','CANCELLED'}
    complete = sum(n['state']=='COMPLETE' for n in nodes)
    status = ('failed' if any(set(i['state'].split(', ')) & failed for i in [*management,*nodes]) else
              'complete' if complete==len(required) and {i['name'] for i in instructions}==required
              and all(i['state']=='COMPLETE' for i in management) else 'waiting')
    return dict(status=status,complete=complete,total=len(required),nodes=nodes,management=management)


class AirService:
    def __init__(self, root, identities, jobs, client_factory=AirClient, ssh_factory=LabSSH, *, site_jobs=None):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.identities, self.jobs = identities, jobs
        self.site_jobs = site_jobs
        self.client_factory, self.ssh_factory = client_factory, ssh_factory
        self.lock = threading.RLock()
        self.stop = threading.Event()
        self.executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix='spx-air')
        self.tasks = {}
        self.readers = {}
        self.deleted = self.root / '.deleted'
        self.deleted.mkdir(exist_ok=True)
        for directory in self.deleted.iterdir():
            if len(directory.name)==32 and all(c in '0123456789abcdef' for c in directory.name) and directory.is_dir():
                shutil.rmtree(directory, ignore_errors=True)
        self.remote_deletions = set()
        self.remote_opening = set()
        self.remote_mutations = set()
        self.verifications = VerificationLogs(self.root)
        self.shells = ShellSessions(self.root / 'shell-known-hosts',identities)
        for path in self.root.glob('*/task.json'):
            try:
                task = json.loads(path.read_text())
                if task['id'] != path.parent.name or len(task['id']) != 32:
                    continue
                if task['status'] in ACTIVE:
                    task.update(status='needs_attention', error='服务已重启。请刷新 AIR 状态；不会自动重复创建或下发。')
                    attempts=task.get('port_setup_attempts',[])
                    if attempts and attempts[-1]['status']=='running':
                        failure=dict(stage=task.get('port_setup_stage'),step=task.get('port_setup_progress',{}),
                                     error_type='ServiceRestart',message=task['error'],at=now())
                        attempts[-1].update(status='failed',finished_at=now(),failure=failure)
                        task['port_setup_failure']=failure
                self.tasks[task['id']] = task
                self.save(task)
                self.verifications.recover(task)
            except (ValueError, KeyError, OSError):
                continue

    def save(self, task):
        path = self.root / task['id'] / 'task.json'
        temp = path.with_suffix('.tmp')
        temp.write_text(json.dumps(task, indent=2, ensure_ascii=False))
        temp.replace(path)

    def update(self, task_id, **values):
        with self.lock:
            task = self.tasks[task_id]
            task.update(values, updated_at=now())
            self.save(task)

    def get(self, user, task_id):
        with self.lock:
            task = self.tasks.get(task_id)
            if not task or task['owner'] != user['id']:
                raise AccessError(404, 'AIR 仿真记录不存在。')
            return copy.deepcopy(task)

    def list(self, user, summary=False):
        def record(task):
            if not summary:
                return task
            fields = ('id','created_at','updated_at','name','source','status','profile_name','profile_id',
                      'simulation_id','remote_state','error','verification_result_run_id')
            report = {k:task['report'][k] for k in ('counts','network_mode') if k in task['report']}
            return dict({k:task[k] for k in fields if k in task}, summary=True,
                        verification=bool(task.get('verification')), report=report)
        with self.lock:
            return [copy.deepcopy(record(t)) for t in sorted(self.tasks.values(), key=lambda t:t['created_at'],reverse=True)
                    if t['owner']==user['id']]

    @contextmanager
    def use(self, user, task_id):
        """Keep local evidence available while a request or worker is using it."""
        with self.lock:
            task = self.get(user, task_id)
            self.readers[task_id] = self.readers.get(task_id, 0) + 1
        try:
            yield task
        finally:
            self.release(task_id)

    def release(self, task_id):
        with self.lock:
            self.readers[task_id] -= 1
            if not self.readers[task_id]:
                del self.readers[task_id]

    def delete_plan(self, user, task_id):
        with self.lock:
            task = self.get(user, task_id)
            if task['status'] in ACTIVE:
                raise AccessError(409, '此方案有任务正在执行，请等待完成后删除。')
            if self.readers.get(task_id):
                raise AccessError(409, '方案文件正在使用，请稍后再删除。')
            destination = self.deleted / task_id
            (self.root / task_id).rename(destination)
            del self.tasks[task_id]
        # The AIR instance is independent; deleting a local plan never calls AIR.
        try:
            shutil.rmtree(destination)
        except OSError:
            return dict(id=task_id, deleted=True, cleanup_pending=True)
        return dict(id=task_id, deleted=True, cleanup_pending=False)

    def verification_history(self, user, task_id):
        with self.use(user, task_id):
            return self.verifications.list(task_id)

    def verification_log(self, user, task_id, run_id, node=None):
        with self.use(user, task_id):
            return self.verifications.file(task_id, run_id, node=node)

    def verification_report(self, user, task_id, run_id, attempt=None, node=None):
        with self.use(user, task_id):
            return self.verifications.report(task_id, run_id, attempt=attempt, node=node)

    def verification_configurations(self, user, task_id, run_id, attempt=None, node=None):
        with self.use(user, task_id):
            return self.verifications.configurations(task_id,run_id,attempt=attempt,node=node)

    def plan_input(self, user, task_id):
        with self.use(user, task_id) as task:
            if task.get('input'):
                inputs = copy.deepcopy(task['input'])
                if task.get('terminal_update'):
                    inputs['selection']['route_policy'] = task['terminal_update']['route_policy']
                return inputs
            # Older bundles already froze the exact nodes; recover their original selection
            # from the immutable source catalog, excluding leaves added automatically.
            try:
                catalog_data = self.source_catalog(task['source']['id'])
                expected = json.loads((self.root/task_id/'bundle'/'expected.json').read_text())
            except (ValueError, OSError, KeyError):
                raise AccessError(409, '此旧方案的来源配置已不存在，请选择新的来源版本。') from None
            planes = task['report'].get('planes',[task['report']['plane']])
            switches = [n for n in catalog_data['switches'] if n['plane'] in planes and n['hostname'] in expected]
            hosts = [n for n in catalog_data['hosts'] if set(planes)<=set(n['planes']) and n['hostname'] in expected]
            if {n['hostname'] for n in switches+hosts} != set(expected):
                raise AccessError(409, '来源配置与保存的方案不匹配，请选择新的来源版本。')
            counts = {}
            for host in hosts:
                counts[host['su_id']] = counts.get(host['su_id'], 0) + 1
            automatic = set(task['report'].get('added_switches', []))
            return dict(source_job=task['source']['id'], profile_id=task['profile_id'], name=task['name'],
                selection=dict(**({'planes':planes} if len(planes)>1 else {'plane':planes[0]}), switches=[n['key'] for n in switches if n['hostname'] not in automatic],
                               hosts=[n['key'] for n in hosts]),
                planning=dict(spine_count=max(sum(n['role']=='spine' and n['plane']==p for n in switches) for p in planes),
                              su_count=max(1,len(counts)), hosts_per_su=max(counts.values(),default=1)))

    def test_profile(self, user, profile_id):
        profile = self.identities.profile(user, profile_id, reveal=True)
        client = None
        try:
            client = self.client_factory(profile)
            result = client.test()
        except AccessError:
            self.identities.record_profile_test(user, profile_id, profile['revision'],
                                                dict(status='failed', tested_at=now()))
            raise
        except Exception as error:
            self.identities.record_profile_test(user, profile_id, profile['revision'],
                                                dict(status='failed', tested_at=now()))
            if getattr(error, 'status_code', None) in (401, 403):
                raise AccessError(502, 'AIR API 拒绝访问（HTTP {status}），请检查 Key 的 AIR 权限及所属组织。'.format(
                    status=error.status_code)) from None
            raise AccessError(502, 'AIR 连接失败，请检查地址、Key、组织权限和服务器网络。') from None
        finally:
            if client is not None:
                client.close()
        summary = dict(status='passed', tested_at=now(),
                       organizations=len(result['organizations']), images=len(result['images']))
        if not self.identities.record_profile_test(user, profile_id, profile['revision'], summary):
            raise AccessError(409, 'Profile 已更新，请重新测试连接。')
        return dict(result, connection_test=summary)

    @staticmethod
    def _control_source(job):
        return dict(id=job['id'], kind='site-network', created_at=job['created_at'], site=job['site'],
                    site_id=job['site_id'], site_revision=job['site_revision'],
                    cluster_name=job['site'], cluster_revision=job['site_revision'])

    @staticmethod
    def _eligible_site(job):
        return (job.get('operation') == 'generate' and job['status'] == 'succeeded'
                and job.get('site_id') and job.get('site_revision'))

    def control_sources(self):
        if self.site_jobs is None:
            return []
        sources = [self._control_source(job) for store in (self.site_jobs, self.jobs)
                   for job in store.list(kind='site-network') if self._eligible_site(job)]
        return sorted(sources, key=lambda item: item['created_at'], reverse=True)

    @contextmanager
    def _generation(self, job_id):
        if not isinstance(job_id, str):
            raise AccessError(400, '请选择来源任务、Profile、仿真名称和节点。')
        # Take a read lease from the store that owns the frozen generation.
        if self.site_jobs is not None:
            for store in (self.site_jobs, self.jobs):
                with store.lock:
                    control = store.jobs.get(job_id, {}).get('kind') == 'site-network'
                if control:
                    with store.use(job_id, kind='site-network') as job:
                        if not self._eligible_site(job):
                            raise AccessError(409, '请先完成 Control 站点版本的配置生成。')
                        yield self._control_source(job), store.root / job_id
                    return
        with self.jobs.use(job_id) as job:
            if job['status'] != 'succeeded':
                raise AccessError(409, '请先完成来源配置生成。')
            yield job, self.jobs.root / job_id

    def source_catalog(self, job_id):
        with self._generation(job_id) as (job, directory):
            data = control_catalog(directory) if job.get('kind') == 'site-network' else catalog(directory / 'result')
            return dict(data, source=job)

    def remote_simulations(self, user, profile_id):
        profile = self.identities.profile(user, profile_id, reveal=True)
        owner = profile.get('simulation_owner', '').strip()
        if not owner:
            raise AccessError(400, '请先在 Profile 中设置 Owner。')
        client = None
        try:
            client = self.client_factory(profile)
            # Enforce the saved Owner here even if the upstream API returns other creators.
            simulations = sorted((s for s in client.simulations() if s.get('owner') == owner),
                                 key=lambda s: s.get('created_at') or '', reverse=True)
        except AccessError:
            raise
        except Exception as error:
            status = getattr(error, 'status_code', None)
            if status in (401, 403):
                raise AccessError(502, 'AIR API 拒绝访问（HTTP {status}），请检查 Key 的 AIR 权限及所属组织。'.format(status=status)) from None
            raise AccessError(502, '无法读取 AIR 仿真列表，请检查 Profile 和服务器网络。') from None
        finally:
            if client is not None:
                client.close()
        return dict(profile_id=profile_id, profile_revision=profile['revision'], simulation_owner=owner, fetched_at=now(),
                    simulations=simulations, owners=sorted({s['owner'] for s in simulations if s['owner']}))

    @contextmanager
    def remote(self, user, profile_id, simulation_id, revision=None):
        if not isinstance(profile_id,str):
            raise AccessError(400,'请选择一个 Profile。')
        try:
            uuid.UUID(simulation_id)
        except (ValueError,TypeError,AttributeError):
            raise AccessError(400,'AIR 实例 ID 无效。') from None
        profile = self.identities.profile(user,profile_id,reveal=True)
        if not profile.get('simulation_owner'):
            raise AccessError(400,'请先在 Profile 中设置 Owner。')
        if revision is not None and revision!=profile['revision']:
            raise AccessError(409,'Profile 已更新，请刷新后重试。')
        client = None
        try:
            client = self.client_factory(profile)
            snapshot = client.snapshot(simulation_id)
            if snapshot['id']!=simulation_id or snapshot.get('creator')!=profile['simulation_owner']:
                raise AccessError(404,'AIR 实例不属于此 Profile 的 Owner。')
            yield profile,client,snapshot
        except AccessError:
            raise
        except Exception as error:
            if getattr(error,'status_code',None)==404:
                raise AccessError(404,'AIR 实例已不存在，请刷新列表。') from None
            raise AccessError(502,'AIR 操作未完成，请刷新实例列表核查结果。') from None
        finally:
            if client is not None:
                client.close()

    def remote_detail(self, user, profile_id, simulation_id):
        with self.remote(user,profile_id,simulation_id) as (profile,client,snapshot):
            with self.lock:
                linked = [t for t in self.tasks.values() if t['simulation_id']==simulation_id and t['api_url']==profile['api_url']]
                busy = any(t['status'] in ACTIVE for t in linked)
                expected = {}
                for task in linked:
                    path = self.root/task['id']/'bundle'/'expected.json'
                    if path.exists():
                        expected.update(json.loads(path.read_text()))
            nodes = []
            for n in snapshot['nodes']:
                role = expected.get(n['name'],{}).get('role')
                if not role:
                    role = 'switch' if n.get('category') in ('SWITCH','NETWORKING','NETWORK','OOB_SWITCH') or n['name']=='oob-mgmt-switch' else 'host'
                if n.get('category')=='OOB_SERVER' or n['name']=='oob-mgmt-server':
                    role='oob'
                nodes.append(dict(n,role=role))
            return dict(id=simulation_id,name=snapshot['name'],state=snapshot['state'],owner=snapshot['creator'],
                profile_id=profile_id,profile_revision=profile['revision'],nodes=nodes,can_delete=not busy,
                can_control=not busy, sleep_at=snapshot.get('sleep_at'), expires_at=snapshot.get('expires_at'))

    def control_remote(self, user, simulation_id, payload):
        if (not isinstance(payload, dict) or not {'profile_id','profile_revision','action'} <= payload.keys()
                or set(payload) - {'profile_id','profile_revision','action','hours'}
                or type(payload['profile_revision']) is not int or payload['action'] not in ('start','stop','extend')):
            raise AccessError(400, 'AIR 实例操作参数不正确。')
        action = payload['action']
        if (action == 'extend' and (type(payload.get('hours')) is not int or payload['hours'] not in (1,4,8,24))
                or action != 'extend' and 'hours' in payload):
            raise AccessError(400, '请选择延长 1、4、8 或 24 小时。')
        with self.remote(user,payload['profile_id'],simulation_id,payload['profile_revision']) as (profile,client,snapshot):
            key = (profile['api_url'],simulation_id)
            with self.lock:
                if (key in self.remote_deletions or key in self.remote_opening or key in self.remote_mutations
                        or any(t['simulation_id']==simulation_id and t['api_url']==profile['api_url']
                               and t['status'] in ACTIVE for t in self.tasks.values())):
                    raise AccessError(409, '此实例有任务正在执行，请等待结束后操作。')
                self.remote_mutations.add(key)
            try:
                snapshot = client.snapshot(simulation_id)
                if snapshot.get('id')!=simulation_id or snapshot.get('creator')!=profile['simulation_owner']:
                    raise AccessError(404,'AIR 实例不属于此 Profile 的 Owner。')
                if self.identities.profile(user,profile['id'])['revision']!=payload['profile_revision']:
                    raise AccessError(409,'Profile 已更新，请刷新后重试。')
                if snapshot['state'] != ('INACTIVE' if action=='start' else 'ACTIVE'):
                    raise AccessError(409, '实例状态已变化，请刷新后操作。')
                if action == 'start' and any(t['simulation_id']==simulation_id and t['api_url']==profile['api_url']
                        and t['report'].get('port_mode')=='breakout' and not t.get('port_setup',{}).get('complete')
                        for t in self.tasks.values()):
                    raise AccessError(409, '此实例的 breakout 配置尚未完成，请在任务详情检查配置阶段。')
                deadline = None
                if action == 'extend':
                    if not snapshot.get('sleep_at'):
                        raise AccessError(409, '当前未设置自动停止时间，无需延长。')
                    def aware(value):
                        date = datetime.fromisoformat(value.replace('Z','+00:00'))
                        if date.tzinfo is None:
                            raise AccessError(502, 'AIR 返回的时间缺少时区，请在 AIR 核查。')
                        return date
                    deadline = max(aware(snapshot['sleep_at']), datetime.now(timezone.utc)) + timedelta(hours=payload['hours'])
                    if snapshot.get('expires_at') and deadline >= aware(snapshot['expires_at']):
                        raise AccessError(409, '延长后的停止时间超过实例自动删除时间，请先在 AIR 调整保留时间。')
                if action == 'stop':
                    self.shells.close_simulation(*key)
                if action == 'extend':
                    client.extend(simulation_id, deadline)
                else:
                    getattr(client,action)(simulation_id)
                current = client.snapshot(simulation_id)
                with self.lock:
                    for task in self.tasks.values():
                        if task['simulation_id']==simulation_id and task['api_url']==profile['api_url']:
                            self.update(task['id'],remote_state=current['state'],runtime=current)
                            self.event(task['id'],'AIR '+action+' requested'+(' until '+deadline.isoformat() if deadline else '')+'.')
                return dict(id=simulation_id,action=action,state=current['state'],sleep_at=current.get('sleep_at'),requested=True)
            finally:
                with self.lock:
                    self.remote_mutations.discard(key)

    def delete_remote(self, user, simulation_id, payload):
        if (not isinstance(payload,dict) or set(payload)!={'profile_id','profile_revision','confirmation_name'}
                or type(payload['profile_revision']) is not int or not isinstance(payload['confirmation_name'],str)):
            raise AccessError(400,'删除 AIR 实例需要 Profile 版本和完整仿真名称。')
        with self.remote(user,payload['profile_id'],simulation_id,payload['profile_revision']) as (profile,client,snapshot):
            if payload['confirmation_name']!=snapshot['name']:
                raise AccessError(400,'请输入完整仿真名称以确认删除。')
            key=(profile['api_url'],simulation_id)
            with self.lock:
                if key in self.remote_deletions or key in self.remote_opening or key in self.remote_mutations or any(t['simulation_id']==simulation_id and t['api_url']==profile['api_url']
                        and t['status'] in ACTIVE for t in self.tasks.values()):
                    raise AccessError(409,'此实例有任务正在执行，请等待结束后删除。')
                self.remote_deletions.add(key)
            try:
                self.shells.close_simulation(*key)
                client.delete(simulation_id)
                with self.lock:
                    for task in self.tasks.values():
                        if task['simulation_id']==simulation_id and task['api_url']==profile['api_url']:
                            self.update(task['id'],status='deleted',remote_state='DELETED',deleted_at=now(),error=None)
                            self.event(task['id'],'AIR instance deleted by confirmed request.')
                return dict(deleted=True,id=simulation_id)
            finally:
                with self.lock:
                    self.remote_deletions.discard(key)

    def open_shell(self, user, payload):
        if (not isinstance(payload,dict) or set(payload)!={'profile_id','profile_revision','simulation_id','node_id','login_role'}
                or type(payload['profile_revision']) is not int or not isinstance(payload['node_id'],str)
                or payload['login_role'] not in ('host','switch','oob')):
            raise AccessError(400,'请选择 AIR 实例、节点和登录类型。')
        with self.remote(user,payload['profile_id'],payload['simulation_id'],payload['profile_revision']) as (profile,client,snapshot):
            if snapshot['state']!='ACTIVE':
                raise AccessError(409,'请先启动 AIR 实例再打开 Shell。')
            node=next((n for n in snapshot['nodes'] if n['id']==payload['node_id']),None)
            if node is None:
                raise AccessError(404,'目标节点不在所选 AIR 实例中。')
            if payload['login_role']=='oob' and node.get('category')!='OOB_SERVER' and node['name']!='oob-mgmt-server':
                raise AccessError(400,'管理服务器登录类型仅用于 oob-mgmt-server。')
            with self.lock:
                key=(profile['api_url'],snapshot['id'])
                if key in self.remote_deletions or key in self.remote_opening or key in self.remote_mutations:
                    raise AccessError(409,'AIR 实例正在操作，请稍后重试。')
                self.remote_opening.add(key)
            try:
                return self.shells.open(user,profile,snapshot,dict(node,role=payload['login_role']))
            finally:
                with self.lock:
                    self.remote_opening.discard(key)

    def prepare(self, user, payload, preview=False):
        allowed = {'source_job', 'profile_id', 'name', 'selection', 'request_id', 'digest', 'planning', 'derived_from', 'port_mode'}
        if not isinstance(payload, dict) or set(payload) - allowed:
            raise AccessError(400, 'AIR 任务参数不正确。')
        required = {'source_job', 'profile_id', 'name', 'selection'}
        if not required <= payload.keys():
            raise AccessError(400, '请选择来源任务、Profile、仿真名称和节点。')
        planning = payload.get('planning')
        if planning is not None and (not isinstance(planning,dict) or set(planning)!={'spine_count','su_count','hosts_per_su'}
                or any(type(v) is not int or not 1<=v<=65536 for v in planning.values())):
            raise AccessError(400, '方案规模参数不正确。')
        if payload.get('derived_from') is not None:
            if not isinstance(payload['derived_from'],str):
                raise AccessError(400, '原方案编号不正确。')
            self.get(user,payload['derived_from'])
        profile = self.identities.profile(user, payload['profile_id'])
        with self._generation(payload['source_job']) as (job, directory):
            control = job.get('kind') == 'site-network'
            if control and planning is not None:
                raise AccessError(400, 'Control 仿真按设备选择，不使用 Plane 或 SU 规模参数。')
            builder = build_control_lab if control else build_lab
            report, files = builder(directory if control else directory / 'result', payload['selection'],
                                    profile, payload['name'], port_mode=payload.get('port_mode', 'flat'))
            # Profile revision and frozen generation ID are part of the confirmation.
            report['digest'] = hashlib.sha256((report['digest'] + profile['id'] + str(profile['revision']) + job['id']).encode()).hexdigest()
            report['source'] = job if control else {k: job.get(k) for k in ('id', 'cluster_id', 'cluster_name', 'cluster_revision')}
            if preview:
                return report
            if payload.get('digest') != report['digest']:
                raise AccessError(409, '配置或 Profile 已变化，请重新预览 AIR 拓扑。')
            request_id = payload.get('request_id')
            if not isinstance(request_id, str) or not 8 <= len(request_id) <= 100:
                raise AccessError(400, '创建任务需要 request_id。')
            with self.lock:
                for existing in self.tasks.values():
                    if existing['owner'] == user['id'] and existing['request_id'] == request_id:
                        if existing['report']['digest'] != report['digest']:
                            raise AccessError(409, '此请求已保存为不同的 AIR 任务。')
                        return copy.deepcopy(existing)
                task_id = uuid.uuid4().hex
                directory = self.root / task_id
                directory.mkdir(mode=0o700)
                bundle = directory / 'bundle'
                for relative, text in files.items():
                    file = bundle / relative
                    file.parent.mkdir(parents=True, exist_ok=True)
                    file.write_text(text)
                (bundle / 'adaptations.json').write_text(json.dumps(report, indent=2))
                (bundle / 'README.txt').write_text(('AIR Control lab derived from a saved site generation.\n'
                    if control else 'AIR routing lab derived from a frozen SPX generation.\n') +
                    'simulation.json defines nodes, links and OOB service. Configuration is applied by the SPX AIR worker.\n'
                    'Hardware-specific functionality is omitted; see adaptations.json. No credentials are included.\n' +
                    ('Use the SPX AIR worker to set and verify the e1000 NIC model on LACP test endpoints.\n'
                     if any(t.get('nic_model') for t in report.get('terminals', [])) else '') +
                    ('Native breakout requires the SPX AIR worker and port-plan.json to create system-template nodes; '
                     'importing simulation.json alone does not reproduce this workflow.\n'
                     if report.get('port_mode')=='breakout' else ''))
                with ZipFile(directory / 'air-lab.zip', 'w', ZIP_DEFLATED) as archive:
                    for file in sorted(bundle.rglob('*')):
                        if file.is_file():
                            archive.write(file, str(file.relative_to(bundle)))
                task = dict(id=task_id, owner=user['id'], request_id=request_id, created_at=now(), updated_at=now(),
                    name=payload['name'].strip(), profile_id=profile['id'], profile_revision=profile['revision'],
                    profile_name=profile['name'], api_url=profile['api_url'], organization=profile['organization'],
                    initialize_access=profile.get('initialize_access', False),
                    source=report['source'], status='prepared', simulation_id=None, remote_state=None,
                    report=report, events=[], error=None,
                    input=copy.deepcopy({k:payload[k] for k in ('source_job','profile_id','name','selection','planning','port_mode') if k in payload}),
                    derived_from=payload.get('derived_from'))
                self.tasks[task_id] = task
                self.save(task)
                return copy.deepcopy(task)

    def event(self, task_id, message):
        with self.lock:
            task = self.tasks[task_id]
            task['events'] = (task['events'] + [dict(at=now(), message=message)])[-200:]
            self.save(task)

    def record_application(self, task_id, result, changes=None):
        with self.lock:
            task = self.tasks[task_id]
            name = result['node']
            application = task['terminal_update' if changes else 'application']
            checkpoint = application['pending'].pop(name)
            entry = dict(result, digest=checkpoint['digest'], unit=checkpoint['unit'])
            application['nodes'].append(entry)
            if changes and result['passed']:
                task.setdefault('terminal_overrides', {})[name] = changes.overrides[name]
                # Keep normal "apply changed" and "retry failed" in sync without
                # replacing the other nodes' application records.
                full = task.get('application')
                if full:
                    full['nodes'] = [entry if n['node'] == name else n for n in full['nodes']]
                    full['all_passed'] = all(n['passed'] for n in full['nodes'])
            outcome = 'applied' if result['passed'] else 'failed'
            self.event(task_id, f'{result["node"]}: configuration {outcome}')

    def update_terminals(self, task_id, ssh, expected, changes):
        task = self.tasks[task_id]
        plan = changes.checkpoint(expected, task.get('terminal_update') or {})
        plan.update(id=uuid.uuid4().hex, started_at=now(),
                    previous_verification=task.get('verification_result_run_id'))
        overrides = dict(task.get('terminal_overrides', {}))
        overrides.update({name: value for name, value in changes.overrides.items() if name not in plan['pending']})
        self.update(task_id, status='applying', terminal_update=plan, terminal_overrides=overrides)
        ssh.apply_units = {n: dict(unit, preserve_hostname=True) for n, unit in plan['pending'].items()}
        ssh.expected = {n: expected[n] for n in ssh.apply_units}
        try:
            if ssh.expected:
                ssh.apply(changes.scripts, lambda result: self.record_application(task_id, result, changes))
        finally:
            ssh.expected = expected
        complete = not plan['pending'] and len(plan['nodes']) == plan['total']
        passed = complete and all(n['passed'] for n in plan['nodes'])
        self.update(task_id, terminal_update=dict(plan, complete=complete, all_passed=passed, finished_at=now()))
        if not passed:
            raise AccessError(502, '部分终端未能更新，请查看记录后重新预览。')

    def action(self, user, task_id, payload):
        if not isinstance(payload, dict):
            raise AccessError(400, 'AIR 操作参数不正确。')
        action = payload.get('action')
        terminal_action = action in ('preview_terminals', 'update_terminals')
        if terminal_action:
            keys = {'action', 'digest', 'route_policy'}
            if action == 'update_terminals':
                keys.add('preview_digest')
            if set(payload) != keys or not isinstance(payload['route_policy'], dict):
                raise AccessError(400, 'AIR 操作参数不正确。')
        elif set(payload) - {'action', 'start', 'apply', 'verify', 'digest', 'apply_mode'}:
            raise AccessError(400, 'AIR 操作参数不正确。')
        if 'apply_mode' in payload and (action != 'apply' or payload['apply_mode'] not in ('all','resume','failed','changed')):
            raise AccessError(400, '不支持此下发模式。')
        if not terminal_action and action not in ('create', 'setup', 'start', 'apply', 'verify', 'refresh'):
            raise AccessError(400, '不支持此 AIR 操作。')
        for key in ('start', 'apply', 'verify'):
            if key in payload and type(payload[key]) is not bool:
                raise AccessError(400, 'AIR 操作开关必须为布尔值。')
        with self.lock:
            task = self.get(user, task_id)
            if task['status'] in ACTIVE:
                raise AccessError(409, '此 AIR 任务正在执行，请等待完成。')
            if payload.get('apply_mode','all') != 'all' and not task.get('application'):
                raise AccessError(409, '需要已有下发记录。')
            if payload.get('apply_mode') in ('failed','changed') and not task['application'].get('complete'):
                raise AccessError(409, '下发中断，请先继续上次下发。')
            if action == 'create' and (task['status'] != 'prepared' or task['simulation_id']):
                raise AccessError(409, '此任务已提交过创建，不会重复创建仿真。')
            if action != 'create' and not task['simulation_id']:
                raise AccessError(409, '任务尚无 AIR 实例 ID。创建结果不确定时请先到 AIR 核查。')
            if action == 'setup' and (task['report'].get('port_mode')!='breakout'
                    or task.get('port_setup_stage') not in ('nodes','ports') or task.get('port_setup',{}).get('complete')):
                raise AccessError(409, '此任务不支持继续 breakout 配置，请检查保存的实例和配置阶段。')
            if ((terminal_action or action in ('start','apply','verify')) and task['report'].get('port_mode') == 'breakout'
                    and not task.get('port_setup', {}).get('complete')):
                raise AccessError(409, '此实例的 breakout 配置尚未完成，请在任务详情检查配置阶段。')
            if payload.get('digest') != task['report']['digest']:
                raise AccessError(409, '请重新查看 AIR 拓扑后提交。')
            if (action=='apply' or action in ('create','setup') and payload.get('apply')) and task['report'].get('mode')=='multi-plane-bond-rr':
                for path in (self.root/task_id/'bundle'/'configs').glob('*.yaml'):
                    config=applied_document(path.read_text())
                    for interface in config.get('interface',{}).values():
                        if any(isinstance(n.get('lladdr'),str) and 'state' in n
                               for n in interface.get('neighbor',{}).get('ipv4',{}).values()):
                            raise AccessError(409, '此 AIR 方案使用旧的静态邻居格式，请调整方案并重新预览、保存。')
            if action in ('create','setup'):
                manifest = json.loads((self.root / task_id / 'bundle' / 'simulation.json').read_text())
                if manifest['name'] != task['name'] or task['report']['name'] != task['name']:
                    raise AccessError(409, '仿真名称与保存的拓扑不一致，请重新预览并保存 AIR 配置。')
            profile = self.identities.profile(user, task['profile_id'], reveal=True)
            if ((profile['api_url'],task['simulation_id']) in self.remote_deletions
                    or (profile['api_url'],task['simulation_id']) in self.remote_mutations or task['status']=='deleted'):
                raise AccessError(409,'AIR 实例已删除或正在删除。')
            if action in ('create','setup') and profile['revision'] != task['profile_revision']:
                raise AccessError(409, 'Profile 已变化；请恢复原设置或重新准备任务。')
            if profile['api_url'] != task['api_url'] or profile['organization'] != task['organization']:
                raise AccessError(409, 'Profile 的 AIR 地址或组织已变化，无法用于原仿真。')
            if not profile.get('organization'):
                raise AccessError(400, '请先在 Profile 选择并保存 AIR 组织。')
            if terminal_action:
                changes = terminal_changes(task, self.root / task_id / 'bundle', payload['route_policy'], profile['revision'])
                if action == 'preview_terminals':
                    return changes.preview
                if payload['preview_digest'] != changes.preview['digest']:
                    raise AccessError(409, '测试终端路由已变化，请重新预览。')
                payload = dict(payload, changes=changes, verify=True)
            use_ssh = action in ('apply', 'verify') or payload.get('apply') or payload.get('verify')
            if use_ssh and not (profile.get('ssh_private_key') or
                all(profile.get(k) for k in ('oob_password', 'switch_password', 'host_password'))):
                raise AccessError(400, '配置下发和验证需要 SSH 私钥或管理节点、交换机、Host 的登录密码。')
            if action in ('create','setup') and (payload.get('apply') or payload.get('verify')) and not payload.get('start'):
                raise AccessError(400, '下发或验证需要同时启动仿真。')
            if sum(t['status'] in ACTIVE for t in self.tasks.values()) >= 4:
                raise AccessError(429, 'AIR 队列已满，请稍后再试。')
            self.update(task_id, status='queued', action=action, error=None, credential_profile_revision=profile['revision'])
            self.executor.submit(self.run, task_id, profile, dict(payload))
            return self.get(user, task_id)

    def pause(self, seconds):
        if self.stop.wait(seconds):
            raise AccessError(503, '服务正在关闭；请稍后刷新 AIR 状态。')

    def wait(self, client, task_id, target, seconds=900, *, started_at=None):
        deadline = time.monotonic() + seconds
        snapshot = None
        history_unavailable = False
        while time.monotonic() < deadline:
            snapshot = client.snapshot(self.tasks[task_id]['simulation_id'])
            self.update(task_id, remote_state=snapshot['state'], runtime=snapshot)
            if started_at and snapshot['state'] in ('INACTIVE', 'INVALID', 'ERROR', 'FAILED'):
                try:
                    errors = client.startup_errors(self.tasks[task_id]['simulation_id'], started_at)
                except Exception:
                    errors = []
                    if not history_unavailable:
                        self.event(task_id, 'AIR startup history could not be read; continuing to check instance state.')
                        history_unavailable = True
                if errors:
                    reason = '; '.join(error['description'] for error in errors)
                    self.update(task_id, startup_failure=dict(started_at=started_at, observed_at=now(),
                                state=snapshot['state'], errors=errors))
                    self.event(task_id, 'AIR startup rejected: ' + reason)
                    raise AccessError(502, 'AIR 启动失败：' + reason)
            if snapshot['state'] in ('INVALID', 'ERROR', 'FAILED'):
                raise AccessError(502, 'AIR 实例启动失败，请检查 AIR History。')
            if snapshot['state'] == target:
                if target != 'ACTIVE' or all(n['state'] == 'ACTIVE' for n in snapshot['nodes']):
                    return snapshot
            self.pause(5)
        if snapshot:
            ready = sum(n['state']=='ACTIVE' for n in snapshot['nodes'])
            raise AccessError(504, f'等待 AIR 状态超时（目标 {target}，当前 {snapshot["state"]}；'
                f'已启动 {ready}/{len(snapshot["nodes"])} 台节点）。实例已保留，请刷新状态后继续。')
        raise AccessError(504, '等待 AIR 状态超时；实例可能仍在启动，请稍后刷新。')

    def wait_access(self, client, task_id, manifest, snapshot, seconds=900):
        # VM ACTIVE does not mean its Agent, OOB bootstrap or account setup is ready.
        # Older instructions can spend 480 seconds in AIR's network readiness check.
        deadline = time.monotonic() + seconds
        previous = None
        while True:
            progress = initialization_progress(snapshot, manifest)
            expired = time.monotonic() >= deadline
            if expired and progress['status']=='waiting':
                progress['status']='timed_out'
            if progress != previous:
                self.update(task_id,access_initialization=progress,runtime=snapshot)
                previous = progress
            if progress['status']=='complete':
                return snapshot
            if progress['status'] in ('failed','timed_out'):
                pending_management = [i for i in progress['management'] if i['state']!='COMPLETE']
                pending = pending_management or [i for i in progress['nodes'] if i['state']!='COMPLETE']
                detail = '; '.join(i['name']+'='+i['state'] for i in pending[:6])
                message = ('AIR 管理网络初始化未完成' if pending_management else
                           'AIR 登录初始化失败' if progress['status']=='failed' else '等待登录初始化超时')
                raise AccessError(502 if progress['status']=='failed' else 504,
                    f'{message}（登录初始化 {progress["complete"]}/{progress["total"]} 完成）：{detail}。')
            self.pause(min(5,max(0,deadline-time.monotonic())))
            snapshot = client.snapshot(self.tasks[task_id]['simulation_id'])

    def run(self, task_id, profile, options):
        with self.lock:
            self.readers[task_id] = self.readers.get(task_id, 0) + 1
        client = None
        verification_run = None
        try:
            action = options['action']
            directory = self.root / task_id
            bundle = directory / 'bundle'
            manifest = json.loads((bundle / 'simulation.json').read_text())
            report = self.tasks[task_id]['report']
            # Access instructions distinguish switches from hosts using the frozen image.
            if report.get('switch_image'):
                profile = dict(profile, switch_image=report['switch_image'])
            port_plan = (json.loads((bundle / 'port-plan.json').read_text())
                         if report.get('port_mode') == 'breakout' else None)
            self.update(task_id, status='checking')
            client = self.client_factory(profile)
            if action == 'create':
                access = client.test()
                images = {i['name'] for i in access['images']}
                required_images = {node['os'] for node in manifest['content']['nodes'].values()}
                if report.get('ra_version') == RA_24 and profile['switch_image'] not in images:
                    raise AccessError(400, '当前 AIR 组织无法访问 RA 2.4 所需镜像 {image}。'.format(image=profile['switch_image']))
                if required_images - images:
                    raise AccessError(400, '所选 AIR 镜像当前不可用，请修改 Profile。')
                if profile.get('initialize_access') and not all(i.get('includes_air_agent') for i in access['images']
                        if i['name'] in required_images):
                    raise AccessError(400, '登录初始化需要带 AIR Agent 的镜像；否则请关闭初始化并准备可用的节点凭据。')
                if port_plan:
                    client.prepare_breakout(port_plan)
                self.update(task_id, status='creating')
                # Persist uncertainty before the mutation. An interrupted POST is never retried.
                self.event(task_id, 'Submitting new simulation; no existing simulation will be changed.')
                simulation_id = (client.create(manifest, task_id, port_plan=port_plan) if port_plan
                                 else client.create(manifest, task_id))
                self.update(task_id, simulation_id=simulation_id,
                            status='starting' if options.get('start') else 'checking')
            simulation_id = self.tasks[task_id]['simulation_id']
            if port_plan and action in ('create','setup'):
                attempts=copy.deepcopy(self.tasks[task_id].get('port_setup_attempts',[]))[-19:]
                attempts.append(dict(id=uuid.uuid4().hex,started_at=now(),status='running'))
                self.update(task_id,port_setup_attempts=attempts,port_setup_failure=None)
                client.on_breakout_progress = lambda step: self.update(task_id, port_setup_progress=step)
                client.setup_journal=copy.deepcopy(self.tasks[task_id].get('port_setup_journal',{}))
                client.on_setup_journal=lambda journal:self.update(task_id,port_setup_journal=journal)
                try:
                    client.breakout_step=dict(operation='wait-inactive')
                    client.on_breakout_progress(client.breakout_step)
                    self.wait(client, task_id, 'INACTIVE', 600)
                    if action == 'create' or self.tasks[task_id].get('port_setup_stage')=='nodes':
                        self.update(task_id, port_setup_stage='nodes')
                        self.event(task_id, 'Creating SN5610 system-template nodes and OOB management network.')
                        if action=='setup':
                            client.prepare_breakout(port_plan)
                            client.create_breakout_nodes(simulation_id, manifest, port_plan, task_id, resume=True)
                        else:
                            client.create_breakout_nodes(simulation_id, manifest, port_plan, task_id)
                        self.wait(client, task_id, 'INACTIVE', 600)
                    self.update(task_id, port_setup_stage='ports')
                    self.event(task_id, ('Continuing' if action=='setup' else 'Configuring')+
                        ' AIR breakout setup on recorded simulation; validating all nodes and existing links first.')
                    setup = client.configure_breakout(simulation_id, manifest, port_plan, task_id)
                except Exception as error:
                    stage = self.tasks[task_id].get('port_setup_stage', 'nodes')
                    code = getattr(error, 'status_code', None)
                    detail = type(error).__name__ + (f' HTTP {code}' if code else '')
                    step = getattr(client, 'breakout_step', {})
                    context = ' / '.join(str(step[k]) for k in ('operation','node','port') if step.get(k)) if isinstance(step,dict) else ''
                    message = str(error) if isinstance(error,AccessError) else (f'AIR breakout {stage} 阶段失败（{detail}）'+
                        (f'：{context}' if context else '')+
                        '。实例 ID 已保留且未启动；连接错误可能未记录在 AIR History，可查看当前步骤并继续 breakout 配置。')
                    failure=dict(stage=stage,step=copy.deepcopy(step) if isinstance(step,dict) else {},error_type=type(error).__name__,message=message,at=now())
                    attempts[-1].update(status='failed',finished_at=now(),failure=failure)
                    self.update(task_id,port_setup_attempts=attempts,port_setup_failure=failure)
                    if isinstance(error,AccessError):raise
                    raise AccessError(502,message) from None
                attempts[-1].update(status='complete',finished_at=now())
                self.update(task_id,port_setup_attempts=attempts)
                self.update(task_id, port_setup=setup, port_setup_stage='complete')
                self.update(task_id, port_setup_progress=dict(operation='complete'))
                self.event(task_id, 'AIR breakout port layout is ready.')
            if action == 'refresh':
                snapshot = client.snapshot(simulation_id)
                self.update(task_id, status='inspected', remote_state=snapshot['state'], runtime=snapshot)
                if self.tasks[task_id].get('initialize_access'):
                    self.update(task_id,access_initialization=initialization_progress(snapshot,manifest))
                return
            starting = action == 'start' or options.get('start')
            new_import = action == 'create' and not port_plan
            check_nics = (new_import or action == 'start') and bool(planned_nics(manifest))
            if starting:
                self.update(task_id, status='starting')
            if starting or check_nics:
                self.wait(client, task_id, 'INACTIVE', 600)
            if check_nics:
                client.check_terminal_nics(simulation_id, manifest, new_import=new_import)
            if starting:
                started_at = now()
                self.update(task_id, startup_failure=None)
                client.start(simulation_id)
                self.event(task_id, 'AIR startup requested; waiting for the instance and all nodes to become ACTIVE.')
                self.update(task_id, status='booting')
                self.wait(client, task_id, 'ACTIVE', started_at=started_at)
            if action in ('apply', 'verify') or options.get('apply') or options.get('verify'):
                snapshot = self.wait(client, task_id, 'ACTIVE', 120)
                self.update(task_id, status='connecting')
                if self.tasks[task_id].get('initialize_access'):
                    snapshot = self.wait_access(client,task_id,manifest,snapshot)
                expected = json.loads((bundle / 'expected.json').read_text())
                # Upgrade verification of old saved plans from their immutable AIR bundle.
                # Do not recalculate topology, production IDs, addresses or aggregates.
                loopbacks = sorted(e['loopback'] for e in expected.values() if e.get('loopback'))
                for name,item in expected.items():
                    config_path = bundle / 'configs' / (name+'.yaml')
                    if item['role']!='host' and 'verification_config' not in item and config_path.is_file():
                        config = applied_document(config_path.read_text())
                        item['verification_config'] = {k:config[k] for k in ('router','vrf','interface','nve','evpn') if k in config}
                        if config.get('system',{}).get('lldp'):
                            item['verification_config']['system'] = {'lldp':config['system']['lldp']}
                        item['plane_loopbacks'] = loopbacks
                actual_names = {n['name'] for n in snapshot['nodes']}
                if snapshot['id'] != simulation_id or not set(expected) <= actual_names or snapshot['name'] != manifest['name']:
                    raise AccessError(409, 'AIR 实例与保存的拓扑不匹配，已停止下发。')
                backups = bind_mlag_backups(expected, snapshot)
                ssh = None
                for attempt in range(12):
                    try:
                        ssh = self.ssh_factory(profile, snapshot, directory, expected)
                        break
                    except AccessError:
                        raise
                    except Exception:
                        if attempt == 11:
                            raise AccessError(502, 'AIR 管理服务器 SSH 登录失败，请检查 Profile 凭据及首次登录状态。') from None
                        self.pause(5)
                try:
                    if action == 'update_terminals':
                        self.update_terminals(task_id, ssh, expected, options['changes'])
                    overrides = self.tasks[task_id].get('terminal_overrides', {})
                    if action == 'apply' or options.get('apply'):
                        files = {str(f.relative_to(bundle)): f.read_text() for f in bundle.rglob('*.sh')}
                        apply_terminal_overrides(expected, overrides, files)
                        inject_mlag_backups(files, backups)
                        plan = application_plan(expected, files, self.tasks[task_id].get('application') or {},
                                                options.get('apply_mode','all'))
                        self.update(task_id, status='applying', application=plan)
                        ssh.apply_units = dict(plan['pending'])
                        ssh.expected = {n:expected[n] for n in ssh.apply_units}
                        if ssh.expected:
                            ssh.apply(files, lambda node_result: self.record_application(task_id, node_result))
                        ssh.expected = expected
                        complete = not plan['pending'] and len(plan['nodes']) == len(expected)
                        passed = complete and all(n['passed'] for n in plan['nodes'])
                        self.update(task_id, application=dict(plan, complete=complete, all_passed=passed))
                        if not passed:
                            raise AccessError(502, '部分节点配置应用失败；请检查节点及验证报告。')
                    if action == 'verify' or options.get('verify'):
                        apply_terminal_overrides(expected, overrides)
                        verification_run = self.verifications.begin(self.tasks[task_id])
                        self.update(task_id, status='verifying', verification_run_id=verification_run)
                        links = json.loads((bundle / 'host-links.json').read_text())
                        started = time.monotonic()
                        for attempt in range(3):
                            verification = ssh.verify(links)
                            summary = self.verifications.attempt(task_id, verification_run, attempt + 1, verification, profile)
                            self.update(task_id, verification=summary, verification_result_run_id=verification_run)
                            if verification['all_passed']:
                                break
                            if attempt < 2:
                                wait = 15
                                if attempt == 0 and backups:
                                    delay = mlag_retry_delay(expected, verification)
                                    wait = max(wait, delay + 5 - (time.monotonic() - started))
                                    if wait > 15:
                                        self.event(task_id, f'MLAG init-delay active. Retrying verification in {wait:.0f}s.')
                                self.pause(wait)
                        if not verification['all_passed']:
                            raise AccessError(502, '部分验证未通过；请查看逐节点验证结果。')
                        self.verifications.finish(task_id, verification_run, 'passed')
                        verification_run = None
                        self.update(task_id, status='verified')
                    else:
                        self.update(task_id, status='applied')
                finally:
                    if ssh:
                        ssh.close()
            else:
                self.update(task_id, status='running' if options.get('start') or action == 'start' else 'created')
            self.event(task_id, 'AIR task finished.')
        except Exception as error:
            task = self.tasks[task_id]
            uncertain = task['status'] == 'creating' and not task['simulation_id'] and not isinstance(error, AccessError)
            message = str(error) if isinstance(error, AccessError) else 'AIR 操作失败，请检查网络、权限和镜像状态。'
            if uncertain:
                message = '创建请求结果不确定；请先到 AIR 核查，系统不会自动重试创建。'
            if verification_run:
                self.verifications.finish(task_id, verification_run, 'failed', message)
            failure = {}
            stage = 'terminal_update' if options['action'] == 'update_terminals' else 'application'
            if task['status'] == 'applying' and not task.get(stage, {}).get('complete'):
                detail = redact(type(error).__name__ + ': ' + str(error), profile)[-8192:]
                failure[stage] = dict(task.get(stage, {}), error_detail=detail)
            self.update(task_id, status='needs_attention' if uncertain else 'failed', error=message, **failure)
        finally:
            try:
                if client:
                    client.close()
            finally:
                self.release(task_id)

    def delete_profile(self, user, profile_id):
        with self.lock:
            if any(t['owner'] == user['id'] and t['profile_id'] == profile_id and t['status'] in ACTIVE
                   for t in self.tasks.values()):
                raise AccessError(409, 'Profile 有正在执行的 AIR 任务，请等待完成。')
            return self.identities.delete_profile(user, profile_id)

    def close(self):
        self.stop.set()
        self.shells.close()
        self.executor.shutdown(wait=True, cancel_futures=True)
