"""Durable, per-run verification evidence. Access is checked by AirService."""
import hashlib
import json
import re
import threading
import uuid
from datetime import datetime, timezone
from zipfile import ZipFile, ZIP_DEFLATED

from .web_identity import AccessError, IdentityStore
from .air_evidence import associate_commands


def timestamp():
    return datetime.now(timezone.utc).isoformat()


def redact(value, profile):
    secrets = sorted({profile[k] for k in IdentityStore.SECRET_FIELDS if profile.get(k)}, key=len, reverse=True)
    secret_keys = {'password','hashed-password','hashed','secret','api-key','private-key','shared-secret','token'}
    def clean(item):
        if isinstance(item, str):
            for secret in secrets:
                item = item.replace(secret, '[REDACTED]')
            # Config snapshots can contain device credentials unrelated to the AIR Profile.
            item = re.sub(r'\$(?:[156]|2[aby]|y)\$[^\s\x22\x27,}\]]+', '[REDACTED-HASH]', item)
            item = re.sub(r'(?im)^(\s*(?:[\x22\x27]?(?:password|hashed-password|hashed|secret|api-key|private-key|shared-secret|token)[\x22\x27]?\s*[:=]|.*?\b(?:password|hashed-password|shared-secret|api-key|private-key)\s+))[^\n]+',
                          r'\1 [REDACTED]', item)
            item = re.sub(r'(?im)^([^\n]*\bsnmp(?:-server)?\b[^\n]*\bcommunity\s+)[^\n]+',r'\1[REDACTED]',item)
            return item
        if isinstance(item, dict):
            sensitive_path = any(part in secret_keys for part in str(item.get('path','')).split('/'))
            return {k: '[REDACTED]' if str(k).lower() in secret_keys or sensitive_path and k in ('expected','actual')
                    else clean(v) for k, v in item.items()}
        if isinstance(item, list):
            return [clean(v) for v in item]
        return item
    return clean(value)


class VerificationLogs:
    def __init__(self, root):
        self.root = root
        # Independent runs can be read concurrently. Bound lock storage across deletions.
        self.locks = [threading.RLock() for _ in range(64)]

    def _lock(self, task_id):
        return self.locks[hash(task_id) % len(self.locks)]

    def directory(self, task_id, run_id):
        if not re.fullmatch(r'[a-f0-9]{32}', run_id):
            raise AccessError(404, '校验日志不存在。')
        directory = self.root / task_id / 'verifications' / run_id
        if not (directory / 'run.json').is_file():
            raise AccessError(404, '校验日志不存在。')
        return directory

    @staticmethod
    def write(path, value):
        temporary = path.with_suffix(path.suffix + '.tmp')
        temporary.write_text(json.dumps(value, ensure_ascii=False, indent=2), encoding='utf-8')
        temporary.chmod(0o600)
        temporary.replace(path)

    def list(self, task_id):
        with self._lock(task_id):
            return sorted((json.loads(p.read_text()) for p in
                           (self.root / task_id / 'verifications').glob('*/run.json')),
                          key=lambda r: r['started_at'], reverse=True)

    def begin(self, task, legacy=False):
        with self._lock(task['id']):
            run_id = uuid.uuid4().hex
            directory = self.root / task['id'] / 'verifications' / run_id
            directory.mkdir(parents=True, mode=0o700)
            run = dict(id=run_id, task_id=task['id'], name=task['name'], simulation_id=task['simulation_id'],
                       started_at=task.get('updated_at', timestamp()) if legacy else timestamp(),
                       finished_at=None, status='running', legacy=legacy, attempts=[])
            self.write(directory / 'run.json', run)
            return run_id

    def attempt(self, task_id, run_id, number, result, profile):
        with self._lock(task_id):
            directory = self.directory(task_id, run_id)
            run = json.loads((directory / 'run.json').read_text())
            if any(a['number']==number for a in run['attempts']):
                raise AccessError(409, '校验轮次已存在。')
            safe = redact(result, profile)
            folder = directory / f'attempt-{number:02d}'
            folder.mkdir(mode=0o700, exist_ok=True)
            overview = []
            for item in safe['nodes']:
                associate_commands(item, historical=True)
                self.write(self._node_path(folder, item['node']), item)
                overview.append(self._summary(item))
            self.write(directory / f'attempt-{number:02d}.json', dict(safe, nodes=overview, split=True))
            run['attempts'].append(dict(number=number, at=timestamp(), all_passed=safe['all_passed'],
                                       nodes=len(safe['nodes']), failed=sum(not n['passed'] for n in safe['nodes'])))
            self.write(directory / 'run.json', run)
            # Keep the current result small; command output belongs only in private log files.
            return {**safe, 'nodes': [dict({k: v for k, v in n.items() if k not in ('commands','config_snapshots')},
                checks=[{k: v for k,v in c.items() if k not in ('neighbors','routes','actual_addresses','mismatches','interfaces','members','counters')}
                        for c in n['checks']]) for n in safe['nodes']]}

    def finish(self, task_id, run_id, status, error=None):
        with self._lock(task_id):
            directory = self.directory(task_id, run_id)
            run = json.loads((directory / 'run.json').read_text())
            run.update(status=status, finished_at=timestamp())
            if error:
                run['error'] = error
            self.write(directory / 'run.json', run)

    def recover(self, task):
        with self._lock(task['id']):
            runs = self.list(task['id'])
            for run in runs:
                if run['status'] == 'running':
                    self.finish(task['id'], run['id'], 'interrupted', 'Service restarted before verification finished.')
            if not runs and task.get('verification'):
                run_id = self.begin(task, legacy=True)
                self.attempt(task['id'], run_id, 1, task['verification'], {})
                self.finish(task['id'], run_id, 'passed' if task['verification']['all_passed'] else 'failed')

    @staticmethod
    def _node_path(folder, node):
        return folder / (hashlib.sha256(node.encode()).hexdigest()+'.json')

    @staticmethod
    def _summary(item, detail=False):
        checks = item.get('checks', [])
        if not detail:
            # Device overview uses counts and command IDs. Detailed paths stay in the node shard.
            checks = [{k:v for k,v in c.items() if k not in ('routes','bandwidth','expected_weights')}
                      if c['check'] in ('fabric_ecmp','weighted_ecmp','evpn_type5','evpn_type2') else c
                      for c in checks]
        return dict({k:v for k,v in item.items() if detail or k!='commands'}, checks=checks,
                    config_snapshots=[{k:v for k,v in c.items() if k not in ('stdout','stderr')}
                                      for c in item.get('config_snapshots',[])])

    @classmethod
    def _records(cls, directory, number, index, node=None):
        for item in index['nodes']:
            if node is not None and item['node'] != node:
                continue
            if index.get('split'):
                path = cls._node_path(directory / f'attempt-{number:02d}', item['node'])
                yield json.loads(path.read_text())
            else:
                yield associate_commands(item, historical=True)

    def _select(self, task_id, run_id, attempt):
        directory = self.directory(task_id, run_id)
        run = json.loads((directory / 'run.json').read_text())
        numbers = [a['number'] for a in run['attempts']]
        if attempt is None:
            return directory, run, numbers[-1] if numbers else None
        if not isinstance(attempt,str) or not re.fullmatch(r'[1-9][0-9]{0,3}',attempt) or int(attempt) not in numbers:
            raise AccessError(404, '校验轮次不存在。')
        return directory, run, int(attempt)

    @staticmethod
    def _index(directory, number):
        if number is None:
            return dict(nodes=[])
        return json.loads((directory / f'attempt-{number:02d}.json').read_text())

    def _report(self, directory, run, number, index, node):
        if node is None and index.get('split'):
            nodes = index['nodes']
        else:
            nodes = [self._summary(n, detail=node is not None)
                     for n in self._records(directory, number, index, node)]
        if node is not None and not nodes:
            raise AccessError(404, '设备不在这次校验记录中。')
        return dict(run=run, attempt=number, nodes=nodes, skipped=index.get('skipped', []))

    def report(self, task_id, run_id, attempt=None, node=None):
        with self._lock(task_id):
            directory, run, number = self._select(task_id,run_id,attempt)
            return self._report(directory,run,number,self._index(directory,number),node)

    def configurations(self, task_id, run_id, attempt=None, node=None):
        """Immutable per-attempt snapshots; access/lifetime lease belongs to AirService."""
        with self._lock(task_id):
            directory, run, number = self._select(task_id,run_id,attempt)
            if number is None:
                raise AccessError(404, '本次校验尚无配置输出。')
            suffix = hashlib.sha256(node.encode()).hexdigest() if node is not None else 'all'
            path = directory/f'configurations-{number:02d}-{suffix}.{"txt" if node else "zip"}'
            if path.exists():
                return path
            index = self._index(directory, number)
            if not any(n.get('config_snapshots') for n in index['nodes'] if node is None or n['node']==node):
                raise AccessError(404, '此设备或校验轮次没有配置输出。')
            nodes = self._records(directory, number, index, node)
            def content(n):
                lines = [f"Node: {n['node']}", f"Run: {run_id} / Attempt: {number}",
                         'Actual configuration snapshot. Credentials redacted. Not a restore bundle.', '']
                if not n.get('config_snapshots'):
                    lines.append('Configuration unavailable: SSH connection or collection failed.')
                for c in n.get('config_snapshots',[]):
                    lines.extend(['='*72,c['name'], '$ '+c['command'],
                                  'Collected: '+str(c['collected']), 'Exit: '+str(c.get('exit','-')), '',
                                  c.get('stdout',''), c.get('stderr',''), c.get('error','')])
                return '\n'.join(lines)+'\n'
            temporary = path.with_suffix(path.suffix+'.tmp')
            if node is not None:
                temporary.write_text(content(next(nodes)),encoding='utf-8')
            else:
                with ZipFile(temporary,'w',ZIP_DEFLATED) as archive:
                    report = self._report(directory,run,number,index,None)
                    archive.writestr('manifest.json',json.dumps(report,ensure_ascii=False,indent=2))
                    archive.writestr('README.txt','Actual per-node configuration snapshots, collected during verification.\n'
                        'Credentials redacted; not for restoration. A failed capture is recorded, not treated as an empty config.\n')
                    for n in nodes:
                        folder = re.sub(r'[^A-Za-z0-9_.-]','_',n['node'])[:80]+'-'+hashlib.sha256(n['node'].encode()).hexdigest()[:8]
                        archive.writestr(folder+'/capture.txt',content(n))
                        for c in n.get('config_snapshots',[]):
                            if c['collected']:
                                archive.writestr(folder+'/'+c['name'],c['stdout'])
            temporary.chmod(0o600)
            temporary.replace(path)
            return path

    def file(self, task_id, run_id, node=None):
        with self._lock(task_id):
            directory = self.directory(task_id, run_id)
            run = json.loads((directory / 'run.json').read_text())
            path = directory / 'verification.txt'
            if node is not None:
                folder = directory / 'nodes'
                folder.mkdir(exist_ok=True, mode=0o700)
                path = folder / (hashlib.sha256(node.encode()).hexdigest() + '.txt')
            if not path.is_file() or path.stat().st_mtime_ns < (directory / 'run.json').stat().st_mtime_ns:
                self.render(directory, run, node=node, destination=path)
            return path

    @classmethod
    def render(cls, directory, run, node=None, destination=None):
        lines = ['SPX AIR Verification', '=' * 72, f"Simulation: {run['name']}",
                 f"Simulation ID: {run['simulation_id']}", f"Run ID: {run['id']}",
                 f"Started (UTC): {run['started_at']}", f"Finished (UTC): {run['finished_at'] or '-'}",
                 f"Status: {run['status']}"]
        if node is not None:
            lines.append('Node: ' + node)
        if run['legacy']:
            lines.append('Imported historical summary. Original command output was not recorded.')
        if run.get('error'):
            lines.append('Error: ' + run['error'])
        found = node is None
        for attempt in run['attempts']:
            lines.extend(['', '=' * 72, f"Attempt {attempt['number']} | {attempt['at']} | " +
                          ('PASS' if attempt['all_passed'] else 'FAIL')])
            index = cls._index(directory, attempt['number'])
            for item in cls._records(directory, attempt['number'], index, node):
                found = True
                lines.extend(['', '-' * 72, f"{item['node']} | {item.get('role', '')} | " +
                              ('PASS' if item['passed'] else 'FAIL')])
                for check in item['checks']:
                    state = 'SKIP' if check.get('skipped') else check.get('status','EVIDENCE').upper() if check.get('informational') else 'PASS' if check['passed'] else 'FAIL'
                    lines.append(f"[{state}] {check['check']} " + json.dumps(
                        {k: v for k, v in check.items() if k not in ('check', 'passed', 'skipped')}, ensure_ascii=False))
                if item.get('error'):
                    lines.append(f"Error ({item.get('error_check', '')}): {item['error']} {item.get('error_detail', '')}")
                for command in item.get('commands', []):
                    lines.extend(['', f"$ {command['command']}",
                                  f"Time: {command['at']} | Duration: {command.get('duration_ms', 0)} ms | Exit: {command.get('exit', '-')}"])
                    for stream in ('stdout', 'stderr'):
                        if command.get(stream):
                            lines.extend([f'[{stream}]', command[stream]])
                        if command.get(stream + '_truncated'):
                            lines.append(f'[{stream} truncated to 64 KiB]')
                    if command.get('error'):
                        lines.append(command['error'])
            if index.get('skipped'):
                lines.append('\nOutside validation scope: ' + ', '.join(index['skipped']))
        if not found:
            raise AccessError(404, '设备不在这次校验记录中。')
        path = destination or directory / 'verification.txt'
        temporary = path.with_suffix('.tmp')
        temporary.write_text('\n'.join(lines) + '\n', encoding='utf-8')
        temporary.chmod(0o600)
        temporary.replace(path)
