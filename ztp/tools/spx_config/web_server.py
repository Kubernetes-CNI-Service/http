"""Browser workspace for offline fabric planning and explicit AIR simulation jobs."""
import copy
import base64
import hashlib
import gzip
import datetime as dt
import json
import ipaddress
import mimetypes
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote, unquote, urlsplit
from zipfile import ZIP_DEFLATED, ZIP_STORED, ZipFile

import yaml

from .generator import validate_layout, profile, ra24_pfc_status
from .inputs import ADDRESS_OPTION_KEYS
from .parameters import resolve_bgp_multipaths, resolve_device_parameters
from .management import resolve_management
from .yaml_input import UniqueKeyLoader, parse_document
from .target import SUPPORTED_TARGETS, DEFAULT_TEMPLATE_NAME, RA_24
from .network_modes import network_mode
from .network_modes.common import loopback_blocks
from .lld_workbook import (LAYOUT_VERSION, IMPORT_FILENAME, export_workbook, open_workbook, metadata,
                           read_changes, differences, pin_target, workbook_filename)
from .web_clusters import ClusterError, ClusterStore
from .baselines import BASELINES
from .naming import naming_preview, switch_devices
from .customer_lld import CUSTOMER_FILENAME, export_customer_workbook
from .web_identity import IdentityStore, AccessError
from .air_service import AirService
from .air_http import auth_route, air_route
from .site_network.inputs import UPLOAD_BODY_LIMIT, prepare_upload
from .site_network.design import site_settings
from .site_network.store import SiteError, SiteStore
from .site_network.web import site_get, site_post

ASSETS = Path(__file__).with_name('web')
MAX_BODY = 8 * 1024 * 1024
MAX_YAML = 2 * 1024 * 1024
JOB_ID = re.compile(r'^[a-f0-9]{32}$')
DESIGN_WORKBOOK_NAME = 'LLD.xlsx'


def refresh_archived_workbook(path, workbook, inputs=None):
    """Refresh both workbooks without changing unrelated archive entries."""
    partial = path.with_suffix('.zip.tmp')
    try:
        with ZipFile(path) as source:
            members = source.infolist()
            existing = [entry for entry in members if entry.filename == DESIGN_WORKBOOK_NAME]
            if inputs is None and len(existing) == 1 and existing[0].file_size == workbook.stat().st_size:
                with source.open(existing[0]) as saved, workbook.open('rb') as current:
                    chunks = iter(lambda: saved.read(128 * 1024), b'')
                    if all(chunk == current.read(len(chunk)) for chunk in chunks):
                        return
            with ZipFile(partial, 'w', ZIP_DEFLATED) as archive:
                archive.comment = source.comment
                for entry in members:
                    if entry.filename == DESIGN_WORKBOOK_NAME or inputs and entry.filename == IMPORT_FILENAME:
                        continue
                    with source.open(entry) as saved, archive.open(copy.copy(entry), 'w') as target:
                        shutil.copyfileobj(saved, target, 128 * 1024)
                archive.write(workbook, DESIGN_WORKBOOK_NAME, compress_type=ZIP_STORED)
                if inputs:
                    archive.write(inputs, IMPORT_FILENAME, compress_type=ZIP_STORED)
        partial.replace(path)
    finally:
        partial.unlink(missing_ok=True)


def allowed_http_hosts(values):
    hosts = {'localhost', '127.0.0.1', '::1'}
    for value in values:
        if not isinstance(value, str):
            raise ValueError('allowed-host 必须为主机名或 IP 地址')
        value = value.strip().lower()
        try:
            ipaddress.ip_address(value)
        except ValueError:
            if not re.fullmatch(r'[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?', value):
                raise ValueError('allowed-host 只接受明确的主机名或 IP，不接受通配符、URL 或端口')
        hosts.add(value)
    return frozenset(hosts)


class HTTPProblem(Exception):
    def __init__(self, status, message):
        self.status, self.message = status, message


def utc_now():
    return dt.datetime.now(dt.timezone.utc).isoformat()


def accepts_gzip(header):
    qualities = {}
    for item in header.split(','):
        coding, *parameters = item.strip().lower().split(';')
        quality = 1.0
        for parameter in parameters:
            key, separator, value = parameter.strip().partition('=')
            if key == 'q' and separator:
                try:
                    quality = float(value)
                except ValueError:
                    quality = 0.0
        qualities[coding] = quality if 0 <= quality <= 1 else 0.0
    return qualities.get('gzip', qualities.get('*', 0)) > 0


def configuration_download_name(job):
    name = job.get('cluster_name')
    if not name:
        return f'unassigned_{job["id"][:8]}_spx.zip'
    name = re.sub(r'[<>:"/\\|?*\x00-\x1f\x7f]', '_', name).strip(' .') or 'cluster'
    name = name.encode('utf-8')[:200].decode('utf-8', errors='ignore')
    revision = job.get('cluster_revision')
    version = f'_v{revision}' if revision is not None else ''
    return f'{name}{version}_spx.zip'


def validate_request(payload):
    if not isinstance(payload, dict) or set(payload) - {'yaml', 'config', 'scope', 'plane'}:
        raise ValueError('请求只接受 yaml / config、scope 和 plane')
    if ('yaml' in payload) == ('config' in payload):
        raise ValueError('必须提供 yaml 或 config，二选一')
    text = payload.get('yaml') if 'yaml' in payload else yaml.safe_dump(
        payload['config'], allow_unicode=True, sort_keys=False)
    if not isinstance(text, str) or len(text.encode('utf-8')) > MAX_YAML:
        raise ValueError('YAML 必须为不超过 2 MiB 的文本')
    # Web inputs are bounded; aliases are unnecessary for the supported schema.
    try:
        if any(isinstance(t, yaml.tokens.AliasToken) for t in yaml.scan(text, Loader=UniqueKeyLoader)):
            raise ValueError('Web 输入不支持 YAML alias；请直接填写参数')
        document = yaml.load(text, Loader=UniqueKeyLoader)
        spec = parse_document(document)
    except (yaml.YAMLError, RecursionError) as error:
        raise ValueError('YAML 格式或嵌套深度不正确') from error
    layout = validate_layout(spec)
    scope = payload.get('scope', 'sample')
    if scope not in ('sample', 'plane', 'all'):
        raise ValueError('scope 必须为 sample / plane / all')
    plane = payload.get('plane', 0)
    spec.size.fabric.validate_plane(plane)
    plan = spec.size.to_plan()
    devices = switch_devices(spec)
    inherited_management = resolve_management(spec, inherit=True)
    mode = network_mode(spec.network_mode)
    underlay_family = mode.underlay_family(spec)
    for device in devices:
        device['overlay_participant'] = mode.overlay_participant(spec, device)
        source = profile(device['role'], spec.target['profile_series'])['config']
        template_defaults = dict(mtu=None, overlay_ttl=2,
            roce_enabled=source['qos']['roce']['state'] == 'enabled',
            ntp_servers=list(source['system']['ntp']['server']))
        uplinks = plan.spine_count * layout['parallel'] if device['role'] == 'leaf' else 0
        device['settings'] = dict(
            inherited={**template_defaults, **resolve_device_parameters(spec, device, uplinks, inherit=True),
                       'loopback': underlay_family.loopback(plan, device)},
            effective={**template_defaults, **resolve_device_parameters(spec, device, uplinks),
                       'loopback': device['loopback']},
            management_inherited=inherited_management[device['device_key']])
        # Inheriting Tenant ECMP still follows this device's Underlay override.
        device['settings']['inherited']['tenant_bgp_multipaths'] = resolve_device_parameters(
            spec, device, uplinks, omit='tenant_bgp_multipaths')['tenant_bgp_multipaths']
    selected = [d for d in devices if scope == 'all' or d['plane_id'] == plane]
    if scope == 'sample':
        selected = [d for d in selected if
                    d['role'] == 'leaf' and d['su_id'] == plan.su_id_start or
                    d['role'] == 'spine' and d['spine_id'] == plan.spine_id_start]
    warnings = []
    if spec.interconnect_cable_length_status != 'within_100m':
        warnings.append('互联线缆长度需确认；超过 100m 时需另行核对 PFC 缓冲参数。')
    if spec.ra_version == RA_24 and ra24_pfc_status(spec, layout) == 'site_values_required':
        warnings.append('RA 2.4 L3EVPN 的 400G PFC 示例仅适用于不超过 100m 的链路。当前规划需要现场确认 PFC 参数。')
    if spec.defaults.get('bgp_lldp_enabled', True):
        warnings.append('BGP–LLDP 需要主机 DOCA XPlane 配合；VF MAC 当前仅输出规划。')
    if scope != 'all':
        warnings.append('样本保留完整集群中的地址与邻居，对端设备可能不在本次输出范围。')
    for key in ('defaults', 'roles', 'devices'):
        if key in document or getattr(spec, key):
            document[key] = getattr(spec, key)
    document['fabric'].update(ra_version=spec.ra_version, platform=spec.platform,
                              model=spec.switch_model, cumulus_version=spec.cumulus_version)
    document['fabric'].update(spec.network_settings)
    for key in ADDRESS_OPTION_KEYS:
        document['fabric'].pop(key, None)
    document['fabric'].update(spec.pool_overrides)
    document['fabric'].pop('fabric_address_family', None)
    if spec.network_mode == 'pure_l3':
        document['tenants'] = []
        document['fabric']['overlay_spines'] = []
    if spec.hosts_per_leaf is not None:
        document['fabric']['hosts_per_leaf'] = spec.hosts_per_leaf
        document['fabric'].pop('hosts_per_su', None)
    normalized = yaml.safe_dump(document, allow_unicode=True, sort_keys=False)
    return spec, dict(
        yaml=normalized,
        config=copy.deepcopy(document),
        summary={
            'default_bgp_multipaths': resolve_bgp_multipaths('auto', plan.spine_count * layout['parallel']),
            'planes': plan.fabric.plane_count, 'su_per_plane': plan.su_count,
            'leaves_per_plane': plan.leaves_per_plane, 'spines_per_plane': plan.spine_count,
            'total_devices': len(devices), 'exported_devices': len(selected),
            'physical_hosts': plan.su_count * spec.hosts_per_su,
            'hosts_per_su': spec.hosts_per_su,
            'hosts_per_leaf_min': spec.hosts_per_leaf_range[0],
            'hosts_per_leaf_max': spec.hosts_per_leaf_range[1],
            'fabric_links': plan.fabric.plane_count * plan.leaves_per_plane * plan.spine_count * layout['parallel'],
            'host_links': plan.fabric.plane_count * plan.su_count * plan.rail_count * spec.hosts_per_su,
            'host_breakout': spec.hardware.breakout_for('leaf', 'downlinks'),
            'fabric_breakout': spec.hardware.breakout_for('leaf', 'uplinks'),
            'downlink_gbps': layout['downlink_bandwidth_gbps'],
            'uplink_gbps': layout['uplink_bandwidth_gbps'],
            'host_ports_used': layout['largest_partition'],
            'host_ports_total': len(layout['leaf_ports']['downlinks']),
            'uplink_ports_used': plan.spine_count * layout['parallel'],
            'uplink_ports_total': len(layout['leaf_ports']['uplinks']),
            'links_per_pair': layout['parallel'], 'overlay_spines': list(spec.overlay_spines),
            'version': spec.cumulus_version, 'ra_version': spec.ra_version,
            'platform': spec.platform, 'model': spec.switch_model, 'profile_id': spec.target['profile_id'],
            'template_name': spec.target['template_name'], **spec.network_settings,
            'host_address_pool': mode.host_family(spec).host_pool,
            'fabric_address_pool': underlay_family.fabric_pool,
            'loopback_pool': underlay_family.loopback_pool,
            'scope': scope, 'plane': plane,
            'loopback_blocks': loopback_blocks(plan, underlay_family)},
        devices=devices, selected_devices=[d['hostname'] for d in selected], warnings=warnings,
        naming=naming_preview(spec, devices))


def run_generation(command, log, timeout=1800):
    """A timed-out job must also stop its rendering worker processes."""
    with subprocess.Popen(command, stdout=log, stderr=log,
                          start_new_session=(os.name == 'posix')) as process:
        try:
            return process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            try:
                if os.name == 'posix':
                    os.killpg(process.pid, signal.SIGKILL)
                else:
                    process.kill()
            except ProcessLookupError:
                pass
            process.wait()
            raise


class JobStore:
    """A single generation worker bounds memory; jobs survive server restarts."""
    def __init__(self, root, deleted_clusters=(), cluster_guard=None):
        self.root = Path(root).resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.lock = threading.RLock()
        self.readers = {}
        self.cluster_guard = cluster_guard
        self.deleted = self.root / '.deleted'
        self.deleted.mkdir(exist_ok=True)
        # Interrupted cleanups stay outside the job catalog and retry on restart.
        for directory in self.deleted.iterdir():
            if JOB_ID.fullmatch(directory.name) and directory.is_dir():
                shutil.rmtree(directory, ignore_errors=True)
        self.executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix='spx-generation')
        self.jobs = {}
        for file in self.root.glob('*/job.json'):
            try:
                job = json.loads(file.read_text(encoding='utf-8'))
                if not JOB_ID.fullmatch(job['id']) or file.parent.name != job['id']:
                    continue
                if job.get('cluster_id') in deleted_clusters:
                    self._retire(job['id'])
                    continue
                if job['status'] in ('queued', 'running'):
                    job.update(status='failed', error='服务已重启，请重新生成。', finished_at=utc_now())
                self.jobs[job['id']] = job
                self._save(job)
            except (OSError, ValueError, KeyError, TypeError):
                continue

    def _save(self, job):
        filename = self.root / job['id'] / 'job.json'
        temp = filename.with_suffix('.tmp')
        temp.write_text(json.dumps(job, ensure_ascii=False, indent=2), encoding='utf-8')
        temp.replace(filename)

    def _retire(self, job_id):
        """Retire artifacts after a committed cluster deletion; retry on startup."""
        source, destination = self.root / job_id, self.deleted / job_id
        try:
            source.rename(destination)
            shutil.rmtree(destination)
            return False
        except FileNotFoundError:
            return source.exists() or destination.exists()
        except OSError:
            return True

    def get(self, job_id):
        if not JOB_ID.fullmatch(job_id):
            raise HTTPProblem(404, '任务不存在')
        with self.lock:
            if job_id not in self.jobs:
                raise HTTPProblem(404, '任务不存在')
            return copy.deepcopy(self.jobs[job_id])

    def list(self, cluster_id=None, *, kind='fabric'):
        with self.lock:
            jobs = [j for j in self.jobs.values() if j.get('kind', 'fabric') == kind]
            if cluster_id == 'unassigned':
                jobs = [j for j in jobs if not j.get('cluster_id')]
            elif cluster_id is not None:
                jobs = [j for j in jobs if j.get('cluster_id') == cluster_id]
            return copy.deepcopy(sorted(jobs, key=lambda j:j['created_at'], reverse=True))

    @contextmanager
    def use(self, job_id, *, kind='fabric'):
        """Keep artifacts available throughout a download or LLD import."""
        with self.lock:
            job = self.get(job_id)
            if job.get('kind', 'fabric') != kind:
                raise HTTPProblem(404, '任务不存在')
            self.readers[job_id] = self.readers.get(job_id, 0) + 1
        try:
            yield job
        finally:
            with self.lock:
                self.readers[job_id] -= 1
                if not self.readers[job_id]:
                    del self.readers[job_id]

    def delete(self, job_id):
        with self.lock:
            job = self.get(job_id)
            if job.get('kind', 'fabric') != 'fabric':
                raise HTTPProblem(404, '任务不存在')
            if job['status'] not in ('succeeded', 'failed'):
                raise HTTPProblem(409, '排队或生成中的任务不能删除，请等待任务结束。')
            if self.readers.get(job_id):
                raise HTTPProblem(409, '任务文件正在下载或用于 LLD 回导，请稍后重试。')
            destination = self.deleted / job_id
            (self.root / job_id).rename(destination)
            del self.jobs[job_id]
        # Removing a large result must not block submission or listing other jobs.
        try:
            shutil.rmtree(destination)
        except OSError:
            return dict(id=job_id, deleted=True, cleanup_pending=True)
        return dict(id=job_id, deleted=True, cleanup_pending=False)

    def _new_job(self):
        if sum(j['status'] in ('queued', 'running') for j in self.jobs.values()) >= 4:
            raise HTTPProblem(429, '已有 4 个任务在排队或生成，请稍后再试')
        job_id = uuid.uuid4().hex
        directory = self.root / job_id
        directory.mkdir(mode=0o700)
        return directory, dict(id=job_id, status='queued', created_at=utc_now(), error=None)

    def _enqueue(self, job, runner, *args):
        self.jobs[job['id']] = job
        self._save(job)
        self.executor.submit(runner, job['id'], *args)
        return copy.deepcopy(job)

    def submit(self, result, cluster=None):
        with self.lock:
            if cluster is not None and self.cluster_guard is not None:
                self.cluster_guard(cluster['id'])
            directory, job = self._new_job()
            (directory / 'fabric-input.yaml').write_text(result['yaml'], encoding='utf-8')
            job['summary'] = result['summary']
            if cluster is not None:
                snapshot = {key: cluster[key] for key in
                            ('id', 'revision', 'name', 'description', 'created_at')}
                (directory / 'cluster.json').write_text(
                    json.dumps(snapshot, ensure_ascii=False, indent=2), encoding='utf-8')
                job.update(cluster_id=cluster['id'], cluster_name=cluster['name'],
                           cluster_revision=cluster['revision'])
            return self._enqueue(job, self._run, result['selected_devices'])

    def validate_site(self, payload):
        site, filename, files = prepare_upload(payload)
        return self._queue_site_validation(dict(site=site, filename=filename), files)

    def validate_site_revision(self, revision):
        files = site_settings(revision['plan'], revision['name'])
        files['plan.json'] = json.dumps(revision['plan'], ensure_ascii=False).encode('utf-8')
        source_info = dict(site=revision['name'], site_id=revision['id'], site_revision=revision['revision'])
        return self._queue_site_validation(source_info, files)

    def _queue_site_validation(self, source_info, files):
        with self.lock:
            directory, job = self._new_job()
            source = directory / 'input'
            source.mkdir()
            for name, content in files.items():
                (source / name).write_bytes(content)
            job.update(kind='site-network', operation='validate', **source_info)
            return self._enqueue(job, self._run_site)

    def generate_site(self, validation_id, source=None):
        source = source or self
        with source.use(validation_id, kind='site-network') as validation, self.lock:
            if validation['operation'] != 'validate' or validation['status'] != 'succeeded':
                raise HTTPProblem(409, '请先完成并通过整站校验。')
            directory, job = self._new_job()
            shutil.copytree(source.root / validation_id / 'input', directory / 'input')
            source_info = {key: validation[key] for key in ('site', 'filename', 'site_id', 'site_revision')
                           if key in validation}
            job.update(kind='site-network', operation='generate', validation_id=validation_id, **source_info)
            return self._enqueue(job, self._run_site)

    def _run_site(self, job_id):
        directory = self.root / job_id
        job = self.get(job_id)
        try:
            self._update(job_id, status='running', phase=job['operation'], started_at=utc_now())
            command = [sys.executable, '-m', 'spx_config.site_network', job['operation'], str(directory), job['site']]
            with (directory / 'generation.log').open('w', encoding='utf-8') as log:
                status = run_generation(command, log)
            report_file = directory / 'site-report.json'
            if not report_file.is_file():
                raise ValueError('站点任务失败，未生成校验报告。')
            report = json.loads(report_file.read_text(encoding='utf-8'))
            self._update(job_id, counts=report['counts'],
                         warning_count=sum(i['severity'] == 'warning' for i in report['issues']),
                         error_count=sum(i['severity'] == 'error' for i in report['issues']))
            if status or not report['ok']:
                raise ValueError('站点校验或配置生成失败，请查看校验报告。')
            if job['operation'] == 'generate':
                self._update(job_id, phase='archive')
                partial = directory / 'configurations.zip.tmp'
                result = directory / 'result'
                with ZipFile(partial, 'w', ZIP_DEFLATED, compresslevel=6) as archive:
                    for file in sorted(result.rglob('*')):
                        if file.is_file():
                            archive.write(file, str(file.relative_to(result)))
                    archive.write(report_file, 'validation-report.json')
                partial.replace(directory / 'configurations.zip')
            self._update(job_id, status='succeeded', phase='complete', finished_at=utc_now())
        except Exception as error:
            shutil.rmtree(directory / 'result', ignore_errors=True)
            (directory / 'configurations.zip.tmp').unlink(missing_ok=True)
            self._update(job_id, status='failed', error=str(error)[:1000], finished_at=utc_now())

    def _update(self, job_id, **values):
        with self.lock:
            self.jobs[job_id].update(values)
            self._save(self.jobs[job_id])

    def _run(self, job_id, names):
        directory = self.root / job_id
        try:
            self._update(job_id, status='running', phase='configurations', started_at=utc_now())
            summary = self.get(job_id)['summary']
            command = [sys.executable, '-m', 'spx_config.cli', 'generate',
                       '--input', str(directory / 'fabric-input.yaml'), '--output', str(directory / 'result')]
            if summary['scope'] != 'all':
                command.extend(['--plane', str(summary['plane'])])
            if summary['scope'] == 'sample':
                for name in names:
                    command.extend(['--device', name])
            # No shell, SSH, nv set, apply or other device execution path.
            with (directory / 'generation.log').open('w', encoding='utf-8') as log:
                returncode = run_generation(command, log)
            if returncode:
                log = (directory / 'generation.log').read_text(encoding='utf-8', errors='replace')
                raise ValueError(log[-3000:].strip() or '配置生成失败')
            result = directory / 'result'
            report = json.loads((result / 'report.json').read_text(encoding='utf-8'))
            shutil.copyfile(directory / 'fabric-input.yaml', result / 'fabric-input.yaml')
            if (directory / 'cluster.json').is_file():
                shutil.copyfile(directory / 'cluster.json', result / 'cluster.json')
            workbook = None
            if self.get(job_id).get('cluster_id'):
                self._update(job_id, phase='lld')
                workbook = export_workbook(directory, self.get(job_id), include_inputs=True)
            self._update(job_id, phase='archive')
            partial = directory / 'configurations.zip.tmp'
            with ZipFile(partial, 'w', ZIP_DEFLATED, compresslevel=6) as archive:
                for file in sorted(result.rglob('*')):
                    if file.is_file():
                        archive.write(file, DESIGN_WORKBOOK_NAME if file == workbook else str(file.relative_to(result)),
                                      compress_type=ZIP_STORED if file.suffix == ".xlsx" else ZIP_DEFLATED)
            partial.replace(directory / 'configurations.zip')
            self._update(job_id, status='succeeded', phase='complete', finished_at=utc_now(),
                         exported_devices=report['exported_device_count'],
                         zip_lld_layout_version=LAYOUT_VERSION if workbook is not None else None,
                         zip_bytes=(directory / 'configurations.zip').stat().st_size)
        except Exception as error:
            self._update(job_id, status='failed', error=str(error)[:3000], finished_at=utc_now())

    def close(self, cancel_pending=False):
        self.executor.shutdown(wait=True, cancel_futures=cancel_pending)
        if cancel_pending:
            with self.lock:
                for job in self.jobs.values():
                    if job['status'] == 'queued':
                        self._update(job['id'], status='failed',
                                     error='服务已停止或重启，请重新生成。', finished_at=utc_now())


class App:
    def __init__(self, data_dir, project_root=None, allowed_hosts=(), baseline_dir=None):
        self.allowed_hosts = allowed_http_hosts(allowed_hosts)
        self.clusters = ClusterStore(Path(data_dir) / 'clusters.sqlite3')
        self.jobs = JobStore(Path(data_dir) / 'jobs', self.clusters.deleted_ids(), self.clusters.ensure_exists)
        site_root = Path(data_dir) / 'site-network'
        self.sites = SiteStore(site_root / 'sites.sqlite3')
        self.site_jobs = JobStore(site_root / 'jobs')
        self.project_root = Path(project_root or Path.cwd()).resolve()
        self.baseline_dir = Path(baseline_dir).resolve() if baseline_dir else self.project_root / 'outputs'
        self.lld_lock = threading.Lock()
        self.archive_lock = threading.Lock()
        self.auth_required = os.environ.get('SPX_AUTH_REQUIRED', '').lower() in ('1', 'true')
        self.identities = IdentityStore(Path(data_dir) / 'access')
        self.air = AirService(Path(data_dir) / 'air', self.identities, self.jobs, site_jobs=self.site_jobs)

    def cluster_deletion(self, cluster_id):
        with self.jobs.lock:
            info = self.clusters.deletion_info(cluster_id)
            jobs = [job for job in self.jobs.jobs.values() if job.get('cluster_id') == cluster_id]
            info['jobs'] = len(jobs)
            info['active_jobs'] = sum(job['status'] in ('queued', 'running') for job in jobs)
            info['in_use_jobs'] = sum(bool(self.jobs.readers.get(job['id'])) for job in jobs)
            identity = [cluster_id, info['revision'], sorted(job['id'] for job in jobs)]
            info['token'] = hashlib.sha256(json.dumps(identity).encode()).hexdigest()
            info['blocked'] = ('集群有关联任务正在生成，请等待任务完成后再删除。' if info['active_jobs'] else
                               '集群文件正在下载或用于 LLD 回导，请完成后再删除。' if info['in_use_jobs'] else None)
            return info

    def delete_cluster(self, cluster_id, token):
        with self.jobs.lock:
            info = self.cluster_deletion(cluster_id)
            if info['blocked']:
                raise HTTPProblem(409, info['blocked'])
            if token != '"' + info['token'] + '"':
                raise HTTPProblem(409, '集群版本或关联任务已变化，请重新打开删除确认。')
            self.clusters.delete(cluster_id, info['revision'])
            jobs = [job['id'] for job in self.jobs.jobs.values() if job.get('cluster_id') == cluster_id]
            for job_id in jobs:
                del self.jobs.jobs[job_id]
        cleanup_pending = False
        for job_id in jobs:
            cleanup_pending = self.jobs._retire(job_id) or cleanup_pending
        return dict(id=cluster_id, deleted=True, versions=info['versions'], jobs=len(jobs),
                    cleanup_pending=cleanup_pending)

    def workbook(self, job_id, layout_version=LAYOUT_VERSION, *, compact=False):
        job = self.jobs.get(job_id)
        if job['status'] != 'succeeded' or not job.get('cluster_id'):
            raise HTTPProblem(409, '请先为已保存的 Cluster 生成配置，再下载可回导 Excel LLD。')
        directory = self.jobs.root / job_id
        if compact and (type(layout_version) is not int or layout_version != LAYOUT_VERSION):
            raise ValueError('回导版布局版本无效。')
        file = directory / 'result' / (IMPORT_FILENAME if compact else workbook_filename(layout_version))
        # Export publishes atomically; ready files need not wait for other exports.
        if file.is_file():
            return file
        with self.lld_lock:
            if not file.is_file():
                export_workbook(directory, job, layout_version, compact=compact)
        return file

    def customer_workbook(self, job_id):
        job = self.jobs.get(job_id)
        if job['status'] != 'succeeded':
            raise HTTPProblem(409, '请先完成配置生成，再下载客户版 LLD。')
        directory = self.jobs.root / job_id
        file = directory / 'result' / CUSTOMER_FILENAME
        if file.is_file():
            return file
        with self.lld_lock:
            if not file.is_file():
                export_customer_workbook(directory, job)
        return file

    def configuration_archive(self, job):
        """Resolve a download while the caller holds the job's artifact lease."""
        job_id = job['id']
        path = self.jobs.root / job_id / 'configurations.zip'
        if not job.get('cluster_id') or job.get('zip_lld_layout_version') == LAYOUT_VERSION or not path.is_file():
            return path
        workbook = self.workbook(job_id)
        with self.archive_lock:
            if self.jobs.get(job_id).get('zip_lld_layout_version') != LAYOUT_VERSION:
                refresh_archived_workbook(path, workbook, self.workbook(job_id, compact=True))
                self.jobs._update(job_id, zip_lld_layout_version=LAYOUT_VERSION, zip_bytes=path.stat().st_size)
        return path

    def import_lld(self, payload, commit=False):
        if not isinstance(payload, dict) or set(payload) != {'xlsx'} or not isinstance(payload['xlsx'], str):
            raise ValueError('Excel 回导需要 xlsx 的 base64 内容。')
        try:
            blob = base64.b64decode(payload['xlsx'], validate=True)
        except ValueError as error:
            raise ValueError('Excel 内容编码无效。') from error
        book = open_workbook(blob)
        original = None
        leases = ExitStack()
        try:
            info = metadata(book)
            if info.get('schema') != 1:
                raise ValueError('不支持此 LLD 工作簿版本。')
            job = leases.enter_context(self.jobs.use(info.get('job_id', '')))
            if info.get('cluster_id') != job.get('cluster_id') or info.get('revision') != job.get('cluster_revision'):
                raise ValueError('Excel 的 Cluster / 版本信息与来源任务不匹配。')
            cluster = self.clusters.get(info['cluster_id'])
            if cluster['revision'] != info['revision']:
                raise HTTPProblem(409, 'Excel 对应的规划已过期，请下载当前版本的 LLD 后再修改。')
            original = open_workbook(self.workbook(job['id'], info.get('layout_version', 1),
                                                   compact=info.get('variant')=='inputs').read_bytes())
            base = pin_target(yaml.safe_load((self.jobs.root / job['id'] / 'fabric-input.yaml').read_text()))
            candidate = read_changes(book, original, base)
            _, result = validate_request({'config': candidate, 'scope': 'all'})
            changes = differences(base, result['config'])
            if not changes:
                _, result = validate_request({'yaml': cluster['yaml'], 'scope': 'all'})
            response = dict(cluster_id=cluster['id'], cluster_name=cluster['name'],
                base_revision=cluster['revision'], changes=changes, summary=result['summary'],
                warnings=result['warnings'], config=result['config'], yaml=result['yaml'])
            if commit:
                if changes:
                    result['summary']['import_source'] = dict(kind='excel-lld', job_id=job['id'],
                        base_revision=cluster['revision'], sha256=hashlib.sha256(blob).hexdigest(), changes=changes)
                    response['cluster'] = self.clusters.save(cluster['id'], cluster['name'], cluster['description'],
                        result, cluster['revision'])
                else:
                    response['cluster'] = cluster
            return response
        finally:
            book.close()
            if original is not None:
                original.close()
            leases.close()

    def baseline(self):
        return [dict(id=key, name=label, size=(self.baseline_dir / relative).stat().st_size,
                     url='/api/baseline/' + key)
                for key, (label, relative) in BASELINES.items()
                if (self.baseline_dir / relative).is_file()]

    def handler(self):
        app = self

        class Handler(BaseHTTPRequestHandler):
            server_version = 'SPXLocal/0.2'
            app_context = app

            def log_message(self, *_args):
                pass

            def _check_origin(self):
                host = self.headers.get('Host', '')
                try:
                    parsed = urlsplit('http://' + host)
                    hostname = parsed.hostname
                    _ = parsed.port
                    if parsed.username or parsed.path or parsed.query or parsed.fragment:
                        hostname = None
                except ValueError:
                    hostname = None
                if hostname not in app.allowed_hosts:
                    raise HTTPProblem(403, 'HTTP Host 不在允许列表中')
                origin = self.headers.get('Origin')
                scheme = 'https' if os.environ.get('SPX_COOKIE_SECURE', '').lower() in ('1','true') else 'http'
                if origin and origin != scheme + '://' + host:
                    raise HTTPProblem(403, '不接受跨站请求')

            def _json(self, status, value):
                blob = json.dumps(value, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
                compressed = len(blob) >= 2048 and accepts_gzip(self.headers.get('Accept-Encoding', ''))
                if compressed:
                    blob = gzip.compress(blob, compresslevel=4, mtime=0)
                self.send_response(status)
                self.send_header('Content-Type', 'application/json; charset=utf-8')
                self.send_header('Content-Length', str(len(blob)))
                self.send_header('Cache-Control', 'no-store')
                self.send_header('Vary', 'Accept-Encoding')
                if compressed:
                    self.send_header('Content-Encoding', 'gzip')
                self.send_header('X-Content-Type-Options', 'nosniff')
                if getattr(self, 'response_cookie', None):
                    self.send_header('Set-Cookie', self.response_cookie)
                    self.response_cookie = None
                self.end_headers()
                self.wfile.write(blob)

            def _file(self, file, download=False, html=False, download_name=None):
                if not file.is_file():
                    raise HTTPProblem(404, '文件不存在')
                static = file.parent == ASSETS
                style_nonce = secrets.token_urlsafe(24) if file in (ASSETS / 'index.html', ASSETS / 'air-shell.html', ASSETS / 'air-report.html') else None
                blob, compressed, etag = None, False, None
                if static:
                    blob = file.read_bytes()
                    if style_nonce:
                        meta = '<head><meta name="spx-style-nonce" content="' + style_nonce + '">'
                        blob = blob.replace(b'<head>',meta.encode(),1)
                    compressed = len(blob) >= 2048 and accepts_gzip(self.headers.get('Accept-Encoding', ''))
                    if compressed:
                        blob = gzip.compress(blob, compresslevel=4, mtime=0)
                    etag = '"' + hashlib.sha256(blob).hexdigest() + '"'
                    tags = [tag.strip().removeprefix('W/') for tag in self.headers.get('If-None-Match', '').split(',')]
                    if etag in tags or '*' in tags:
                        self.send_response(304)
                        self.send_header('ETag', etag)
                        self.send_header('Cache-Control', 'no-cache')
                        self.send_header('Vary', 'Accept-Encoding')
                        self.end_headers()
                        return
                self.send_response(200)
                mime = mimetypes.guess_type(str(file))[0] or 'application/octet-stream'
                if mime == 'text/plain':
                    mime += '; charset=utf-8'
                self.send_header('Content-Type', mime)
                self.send_header('Content-Length', str(len(blob) if blob is not None else file.stat().st_size))
                self.send_header('Cache-Control', 'no-store' if style_nonce else 'no-cache' if static else 'no-store')
                if static:
                    self.send_header('ETag', etag)
                    self.send_header('Vary', 'Accept-Encoding')
                if compressed:
                    self.send_header('Content-Encoding', 'gzip')
                self.send_header('X-Content-Type-Options', 'nosniff')
                self.send_header('Content-Security-Policy',
                                 "default-src 'none'; style-src 'unsafe-inline'; sandbox allow-downloads" if html or file.suffix == '.svg' else
                                 "default-src 'self'; script-src 'self'; style-src 'self'" +
                                 (" 'nonce-" + style_nonce + "'" if style_nonce else '') +
                                 "; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
                if download:
                    self.send_header('Content-Disposition', "attachment; filename*=UTF-8''" +
                                     quote(download_name or file.name, safe=''))
                self.end_headers()
                if blob is not None:
                    self.wfile.write(blob)
                else:
                    with file.open('rb') as stream:
                        shutil.copyfileobj(stream, self.wfile, 128 * 1024)

            def _dispatch(self, post=False, delete=False):
                try:
                    self._check_origin()
                    url = urlsplit(self.path)
                    path = unquote(url.path)
                    user = app.identities.user(self.headers.get('Cookie')) if path.startswith('/api/') else None
                    if path.startswith('/api/') and not path.startswith('/api/auth/') and (
                            app.auth_required or path.startswith('/api/air/')) and not user:
                        raise AccessError(401, '请先登录。')
                    if delete:
                        if path.startswith('/api/air/'):
                            return self._json(200, air_route(app, path, None, user, parse_qs(url.query), delete=True))
                        cluster = re.fullmatch(r'/api/clusters/([a-f0-9]{32})', path)
                        if cluster:
                            return self._json(200, app.delete_cluster(cluster.group(1), self.headers.get('If-Match')))
                        match = re.fullmatch(r'/api/jobs/([a-f0-9]{32})', path)
                        if not match:
                            raise HTTPProblem(404, '接口不存在')
                        return self._json(200, app.jobs.delete(match.group(1)))
                    if post:
                        if self.headers.get('Content-Type', '').split(';')[0].strip() != 'application/json':
                            raise HTTPProblem(415, '请求需要 application/json')
                        try:
                            length = int(self.headers.get('Content-Length', '0'))
                        except ValueError:
                            raise HTTPProblem(400, '请求长度不正确')
                        limit = MAX_BODY
                        if path in ('/api/lld/preview', '/api/lld/import'):
                            limit = 28 * 1024 * 1024
                        elif path == '/api/site-network/validate':
                            limit = UPLOAD_BODY_LIMIT
                        elif path == '/api/site-network/import':
                            limit = UPLOAD_BODY_LIMIT + 16 * 1024 * 1024
                        elif path.startswith('/api/site-network/sites') or path == '/api/site-network/preview':
                            limit = 16 * 1024 * 1024
                        if length < 1 or length > limit:
                            raise HTTPProblem(413, '请求为空或超过允许大小')
                        payload = json.loads(self.rfile.read(length).decode('utf-8'))
                        if path.startswith('/api/auth/'):
                            return self._json(200, auth_route(self, path, payload, user))
                        if path.startswith('/api/air/'):
                            return self._json(200, air_route(app, path, payload, user, parse_qs(url.query)))
                        if path.startswith('/api/site-network/'):
                            status, result = site_post(app, path, payload)
                            return self._json(status, result)
                        if path in ('/api/lld/preview', '/api/lld/import'):
                            return self._json(201 if path.endswith('/import') else 200,
                                app.import_lld(payload, commit=path.endswith('/import')))
                        if path == '/api/clusters':
                            if not isinstance(payload, dict) or set(payload) - {'name', 'description', 'yaml', 'config'}:
                                raise ValueError('创建 Cluster 需要 name、description 和 yaml 或 config')
                            _, result = validate_request({k: v for k, v in payload.items() if k in ('yaml', 'config')} |
                                                         {'scope': 'all'})
                            return self._json(201, app.clusters.create(payload.get('name'), payload.get('description', ''), result))
                        cluster_action = re.fullmatch(r'/api/clusters/([a-f0-9]{32})/(revisions|restore)', path)
                        if cluster_action:
                            cluster_id, action = cluster_action.groups()
                            if not isinstance(payload, dict):
                                raise ValueError('请求必须为 JSON 对象')
                            if action == 'restore':
                                if set(payload) != {'revision', 'base_revision'}:
                                    raise ValueError('恢复版本需要 revision 和 base_revision')
                                return self._json(201, app.clusters.restore(cluster_id, payload['revision'], payload['base_revision']))
                            if set(payload) - {'name', 'description', 'yaml', 'config', 'base_revision'}:
                                raise ValueError('保存 Cluster 参数不正确')
                            _, result = validate_request({k: v for k, v in payload.items() if k in ('yaml', 'config')} |
                                                         {'scope': 'all'})
                            return self._json(201, app.clusters.save(cluster_id, payload.get('name'),
                                payload.get('description', ''), result, payload.get('base_revision')))
                        if path not in ('/api/validate', '/api/jobs'):
                            raise HTTPProblem(404, '接口不存在')
                        if path == '/api/jobs' and isinstance(payload, dict) and 'cluster_id' in payload:
                            if set(payload) - {'cluster_id', 'revision', 'scope', 'plane'} or 'revision' not in payload:
                                raise ValueError('Cluster 任务需要 cluster_id、revision，可选 scope、plane')
                            cluster = app.clusters.get(payload['cluster_id'], ClusterStore.version(payload['revision']))
                            _, result = validate_request({'yaml': cluster['yaml'], 'scope': payload.get('scope', 'sample'),
                                                          'plane': payload.get('plane', 0)})
                            return self._json(202, app.jobs.submit(result, cluster))
                        _spec, result = validate_request(payload)
                        if path == '/api/validate':
                            return self._json(200, result)
                        return self._json(202, app.jobs.submit(result))
                    if path in ('/', '/index.html'):
                        return self._file(ASSETS / 'index.html')
                    if path == '/air/shell':
                        return self._file(ASSETS / 'air-shell.html')
                    if path == '/air/report':
                        return self._file(ASSETS / 'air-report.html')
                    if path == '/healthz':
                        return self._json(200, {'status': 'ok'})
                    if path.startswith('/api/auth/'):
                        return self._json(200, auth_route(self, path, None, user))
                    air_download = re.fullmatch(r'/api/air/labs/([a-f0-9]{32})/download', path)
                    if air_download:
                        with app.air.use(user, air_download.group(1)) as task:
                            name = re.sub(r'[^A-Za-z0-9_.-]', '_', task['name'])[:100] + '_air.zip'
                            return self._file(app.air.root / task['id'] / 'air-lab.zip', download=True, download_name=name)
                    verification_log = re.fullmatch(r'/api/air/labs/([a-f0-9]{32})/verifications/([a-f0-9]{32})/log', path)
                    if verification_log:
                        task_id, run_id = verification_log.groups()
                        with app.air.use(user, task_id):
                            node = parse_qs(url.query).get('node',[None])[0]
                            file = app.air.verification_log(user, task_id, run_id, node=node)
                            return self._file(file, download=parse_qs(url.query).get('download') == ['1'],
                                              download_name='air-verification-' + run_id + ('-node' if node is not None else '') + '.txt')
                    configuration_capture = re.fullmatch(r'/api/air/labs/([a-f0-9]{32})/verifications/([a-f0-9]{32})/configs', path)
                    if configuration_capture:
                        task_id, run_id = configuration_capture.groups()
                        with app.air.use(user,task_id) as task:
                            query = parse_qs(url.query)
                            node = query.get('node',[None])[0]
                            file = app.air.verification_configurations(user,task_id,run_id,
                                attempt=query.get('attempt',[None])[0],node=node)
                            name = re.sub(r'[^A-Za-z0-9_.-]','_',task['name'])[:80]+'_running-configs'+('.txt' if node is not None else '.zip')
                            return self._file(file,download=node is None or query.get('download')==['1'],download_name=name)
                    if path.startswith('/api/air/'):
                        return self._json(200, air_route(app, path, None, user, parse_qs(url.query)))
                    if path in ('/assets/app.js', '/assets/style.css', '/assets/clusters.css',
                                '/assets/site-network.js', '/assets/site-choices.js', '/assets/site-network.css',
                                '/assets/air.js', '/assets/air.css', '/assets/account.js', '/assets/account.css', '/assets/air-topology.js', '/assets/air-topology.css', '/assets/g6.min.js',
                                '/assets/air-console.js', '/assets/air-shell-page.js', '/assets/air-shell.css',
                                '/assets/air-report.js', '/assets/air-report.css',
                                '/assets/xterm.js', '/assets/xterm.css',
                                '/assets/appearance.css', '/assets/preferences.js', '/assets/nvidia-logo.svg',
                                '/assets/translations.json'):
                        return self._file(ASSETS / path.rsplit('/', 1)[1])
                    if path == '/api/targets':
                        return self._json(200, list(SUPPORTED_TARGETS))
                    if path == '/api/examples':
                        examples = []
                        for name, title, filename, description in [
                            ('current', DEFAULT_TEMPLATE_NAME, 'two-tier.yaml', '四 Plane Two-tier IPv4 L3EVPN 默认规划。'),
                            ('small', DEFAULT_TEMPLATE_NAME + ' · 小规模验证', 'two-tier-small.yaml', '适用于配置检查和小规模实验的 Two-tier 规划。'),
                            ('pure-l3', 'GB300-2.3.2-PUREL3-U-IPV4-H-IPV4', 'two-tier-pure-l3.yaml', '四 Plane Two-tier IPv4 Pure L3 默认规划。')]:
                            text = (ASSETS / 'examples' / filename).read_text(encoding='utf-8')
                            examples.append(dict(id=name, title=title, description=description, yaml=text,
                                                 config=yaml.load(text, Loader=UniqueKeyLoader)))
                        config = copy.deepcopy(examples[0]['config'])
                        config['fabric'].update(ra_version=RA_24, cumulus_version='5.19.0',
                                                fabric_breakout=4, links_per_pair=2)
                        config['mac'].pop('vf_oui', None)
                        examples.append(dict(id='ra24', title='GB300-2.4-L3EVPN-U-IPV4-O-IPV4',
                            description='RA 2.4 East-West，四 Plane，每对 Leaf–Spine 两条 200G 链路。',
                            yaml=yaml.safe_dump(config, allow_unicode=True, sort_keys=False), config=config))
                        return self._json(200, examples)
                    if path == '/api/jobs':
                        cluster_id = parse_qs(url.query).get('cluster_id', [None])[0]
                        if cluster_id is not None and cluster_id != 'unassigned':
                            app.clusters.get(cluster_id)
                        return self._json(200, app.jobs.list(cluster_id))
                    if path.startswith('/api/site-network/'):
                        return site_get(self, app, path, parse_qs(url.query))
                    if path == '/api/clusters':
                        return self._json(200, app.clusters.list())
                    deletion = re.fullmatch(r'/api/clusters/([a-f0-9]{32})/deletion', path)
                    if deletion:
                        return self._json(200, app.cluster_deletion(deletion.group(1)))
                    cluster_match = re.fullmatch(r'/api/clusters/([a-f0-9]{32})(?:/revisions(?:/([0-9]+)(/input\.yaml)?)?)?', path)
                    if cluster_match:
                        cluster_id, number, download = cluster_match.groups()
                        if number is None and path.endswith('/revisions'):
                            return self._json(200, app.clusters.revisions(cluster_id))
                        revision = app.clusters.get(cluster_id, int(number) if number else None)
                        if download:
                            blob = revision['yaml'].encode('utf-8')
                            self.send_response(200)
                            self.send_header('Content-Type', 'application/yaml; charset=utf-8')
                            self.send_header('Content-Disposition',
                                f'attachment; filename="cluster-{cluster_id[:8]}-v{number}.yaml"')
                            self.send_header('Content-Length', str(len(blob)))
                            self.send_header('Cache-Control', 'no-store')
                            self.send_header('X-Content-Type-Options', 'nosniff')
                            self.end_headers()
                            return self.wfile.write(blob)
                        return self._json(200, revision)
                    if path == '/api/baseline':
                        return self._json(200, app.baseline())
                    if path.startswith('/api/baseline/'):
                        key = path.rsplit('/', 1)[1]
                        if key not in BASELINES:
                            raise HTTPProblem(404, '基线文件不存在')
                        return self._file(app.baseline_dir / BASELINES[key][1], download=True)
                    inputs_match = re.fullmatch(r'/api/jobs/([a-f0-9]{32})/import-lld.xlsx', path)
                    if inputs_match:
                        with app.jobs.use(inputs_match.group(1)):
                            return self._file(app.workbook(inputs_match.group(1), compact=True),
                                              download=True, download_name=IMPORT_FILENAME)
                    workbook_match = re.fullmatch(r'/api/jobs/([a-f0-9]{32})/lld.xlsx', path)
                    if workbook_match:
                        with app.jobs.use(workbook_match.group(1)):
                            return self._file(app.workbook(workbook_match.group(1)), download=True,
                                              download_name=DESIGN_WORKBOOK_NAME)
                    customer_match = re.fullmatch(r'/api/jobs/([a-f0-9]{32})/customer-lld.xlsx', path)
                    if customer_match:
                        with app.jobs.use(customer_match.group(1)) as job:
                            name = configuration_download_name(job)[:-len('_spx.zip')] + '_LLD_Customer.xlsx'
                            return self._file(app.customer_workbook(job['id']), download=True, download_name=name)
                    match = re.fullmatch(r'/api/jobs/([a-f0-9]{32})(?:/(download|files)(?:/(.*))?)?', path)
                    if match:
                        job_id, action, relative = match.groups()
                        with app.jobs.use(job_id) as job:
                            if action is None:
                                return self._json(200, job)
                            if job['status'] != 'succeeded':
                                raise HTTPProblem(409, '任务尚未成功完成')
                            directory = app.jobs.root / job_id
                            if action == 'download' and relative is None:
                                return self._file(app.configuration_archive(job), download=True,
                                                  download_name=configuration_download_name(job))
                            if action == 'files' and relative:
                                root = (directory / 'result').resolve()
                                file = (root / relative).resolve()
                                try:
                                    file.relative_to(root)
                                except ValueError:
                                    raise HTTPProblem(403, '文件路径超出任务范围')
                                return self._file(file, download=file.suffix != '.html', html=file.suffix == '.html')
                    raise HTTPProblem(404, '页面或接口不存在')
                except HTTPProblem as error:
                    self._json(error.status, {'error': error.message})
                except AccessError as error:
                    self._json(error.status, {'error': str(error)})
                except (ClusterError, SiteError) as error:
                    self._json(error.status, {'error': str(error)})
                except (ValueError, TypeError, UnicodeError, RecursionError) as error:
                    self._json(400, {'error': str(error)})
                except (BrokenPipeError, ConnectionResetError):
                    return
                except Exception:
                    self._json(500, {'error': '服务处理失败，请检查本地服务状态'})

            def do_GET(self):
                self._dispatch()

            def do_POST(self):
                self._dispatch(post=True)

            def do_DELETE(self):
                self._dispatch(delete=True)

        return Handler


def make_server(port=8765, data_dir='.spx-web', project_root=None, host='127.0.0.1', allowed_hosts=(), baseline_dir=None):
    if type(port) is not int or not 0 <= port <= 65535:
        raise ValueError('port 必须为 0–65535 的整数')
    app = App(data_dir, project_root, allowed_hosts, baseline_dir)
    try:
        server = ThreadingHTTPServer((host, port), app.handler())
    except Exception:
        app.jobs.close()
        app.site_jobs.close()
        raise
    server.app = app
    return server


def serve(port=8765, data_dir='.spx-web', host='127.0.0.1', allowed_hosts=(), baseline_dir=None):
    server = make_server(port, data_dir, host=host, allowed_hosts=allowed_hosts, baseline_dir=baseline_dir)
    print(f'SPX Web: http://{host}:{server.server_port}', flush=True)
    print('Offline configuration generation. Stop with Ctrl+C.', flush=True)
    stopping = threading.Event()

    def stop(_signum, _frame):
        if not stopping.is_set():
            stopping.set()
            threading.Thread(target=server.shutdown, daemon=True).start()

    previous = signal.signal(signal.SIGTERM, stop)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        server.app.air.close()
        server.app.jobs.close(cancel_pending=True)
        server.app.site_jobs.close(cancel_pending=True)
        signal.signal(signal.SIGTERM, previous)
