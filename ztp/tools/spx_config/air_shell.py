"""Short-lived, account-scoped browser SSH sessions; terminal content stays in memory."""
import base64
import threading
import time
import uuid

from .air_runtime import LabSSH
from .web_identity import AccessError


class ShellSessions:
    def __init__(self, root, identities, ssh_factory=LabSSH):
        self.root, self.identities, self.ssh_factory = root, identities, ssh_factory
        self.lock = threading.RLock()
        self.sessions, self.pending = {}, {}
        self.stop = threading.Event()
        self.reaper = threading.Thread(target=self.reap, daemon=True, name='spx-air-shells')
        self.reaper.start()

    def reap(self):
        while not self.stop.wait(30):
            with self.lock:
                expired = [sid for sid,s in self.sessions.items()
                           if time.monotonic()-s['activity']>900 or time.monotonic()-s['created']>28800]
            for sid in expired:
                self.close_session(None, sid)

    def open(self, user, profile, snapshot, node):
        uid = user['id']
        with self.lock:
            count = sum(s['owner']==uid for s in self.sessions.values()) + self.pending.get(uid,0)
            if count>=4 or len(self.sessions)+sum(self.pending.values())>=16:
                raise AccessError(429, 'Shell 会话已达上限，请先关闭其它终端。')
            self.pending[uid] = self.pending.get(uid,0)+1
        ssh = client = channel = None
        try:
            directory = self.root / profile['id'] / snapshot['id']
            directory.mkdir(parents=True, exist_ok=True, mode=0o700)
            expected = {node['name']: {'role':node['role']}}
            ssh = self.ssh_factory(profile,snapshot,directory,expected)
            client = ssh.jump if node.get('category')=='OOB_SERVER' or node['name']=='oob-mgmt-server' else ssh.connect(node['name'])
            channel = client.invoke_shell(term='xterm-256color',width=100,height=28)
            channel.settimeout(3)
            sid = uuid.uuid4().hex
            stamp = time.monotonic()
            with self.lock:
                if self.stop.is_set():
                    raise RuntimeError('Service is stopping')
                self.sessions[sid] = dict(owner=uid,profile_id=profile['id'],revision=profile['revision'],
                    simulation_id=snapshot['id'],api_url=profile['api_url'],ssh=ssh,client=client,channel=channel,
                    activity=stamp,created=stamp,lock=threading.Lock(),seq=0,cols=100,rows=28)
            return dict(id=sid,node=node['name'],cols=100,rows=28)
        except Exception:
            for resource in (channel,client,ssh):
                if resource is not None:
                    resource.close()
            raise AccessError(502,'Shell 连接失败，请检查 Profile 的 SSH 凭据及节点状态。') from None
        finally:
            with self.lock:
                self.pending[uid] -= 1

    def exchange(self, user, sid, payload):
        try:
            size=len(payload.get('input','').encode()) if isinstance(payload,dict) and isinstance(payload.get('input',''),str) else 8193
        except UnicodeEncodeError:
            size=8193
        if (not isinstance(payload,dict) or set(payload)-{'input','seq','cols','rows'}
                or size>8192
                or type(payload.get('seq')) is not int or payload['seq']<1
                or any(type(payload.get(k)) is not int or not 2<=payload[k]<=500 for k in ('cols','rows'))):
            raise AccessError(400,'Shell 请求参数不正确。')
        with self.lock:
            s = self.sessions.get(sid)
        if not s or s['owner']!=user['id']:
            raise AccessError(404,'Shell 会话不存在或已过期。')
        profile = self.identities.profile(user,s['profile_id'])
        if profile['revision']!=s['revision']:
            self.close_session(user,sid)
            raise AccessError(409,'Profile 已变化，请重新打开 Shell。')
        with s['lock']:
            if time.monotonic()-s['activity']>900 or time.monotonic()-s['created']>28800:
                raise AccessError(410,'Shell 会话不存在或已过期。')
            channel = s['channel']
            try:
                if payload['seq']>s['seq']:
                    if (payload['cols'],payload['rows'])!=(s['cols'],s['rows']):
                        channel.resize_pty(width=payload['cols'],height=payload['rows'])
                        s.update(cols=payload['cols'],rows=payload['rows'])
                    if payload.get('input'):
                        channel.sendall(payload['input'].encode())
                        s['activity'] = time.monotonic()
                    s['seq'] = payload['seq']
                output = bytearray()
                while len(output)<65536 and channel.recv_ready():
                    chunk = channel.recv(min(16384,65536-len(output)))
                    if not chunk:
                        break
                    output.extend(chunk)
                if output:
                    s['activity'] = time.monotonic()
                closed = channel.closed or channel.exit_status_ready()
                if closed:
                    s['activity'] = 0
                return dict(output=base64.b64encode(output).decode(),closed=closed,seq=s['seq'])
            except Exception:
                s['activity'] = 0
                raise AccessError(502,'Shell 连接已中断，请重新打开。') from None

    def close_session(self, user, sid):
        with self.lock:
            s = self.sessions.get(sid)
            if not s or user is not None and s['owner']!=user['id']:
                if user is not None:
                    raise AccessError(404,'Shell 会话不存在或已过期。')
                return
            self.sessions.pop(sid)
        with s['lock']:
            for key in ('channel','client','ssh'):
                s[key].close()
        return dict(closed=True)

    def close_simulation(self, endpoint, simulation_id):
        with self.lock:
            ids = [sid for sid,s in self.sessions.items() if s['api_url']==endpoint and s['simulation_id']==simulation_id]
        for sid in ids:
            self.close_session(None,sid)

    def close(self):
        self.stop.set()
        with self.lock:
            ids = list(self.sessions)
        for sid in ids:
            self.close_session(None,sid)
        self.reaper.join(timeout=2)
