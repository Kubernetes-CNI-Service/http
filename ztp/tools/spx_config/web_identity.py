"""Local accounts, expiring sessions and encrypted, owner-scoped AIR profiles."""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import threading
import time
import uuid
from contextlib import contextmanager
from http.cookies import SimpleCookie
from pathlib import Path
from urllib.parse import urlsplit


class AccessError(ValueError):
    def __init__(self, status, message):
        self.status = status
        super().__init__(message)


def private_file(path, content):
    """Create once, without truncating an existing key or following a symlink."""
    try:
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        return
    with os.fdopen(fd, 'w') as stream:
        stream.write(content)


class IdentityStore:
    SESSION_SECONDS = 8 * 3600
    SECRET_FIELDS = ('api_key', 'ssh_private_key', 'ssh_passphrase', 'oob_password',
                     'switch_password', 'host_password')
    PUBLIC_FIELDS = ('name', 'api_url', 'organization', 'simulation_owner', 'switch_image', 'host_image',
                     'oob_username', 'switch_username', 'host_username', 'initialize_access')

    def __init__(self, root):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.path = self.root / 'identity.sqlite3'
        self.lock = threading.RLock()
        self.failures = {}
        with self.db() as db:
            db.executescript('''
                PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS users
                  (id TEXT PRIMARY KEY, username TEXT UNIQUE COLLATE NOCASE,
                   password TEXT NOT NULL, admin INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS sessions
                  (digest TEXT PRIMARY KEY, user_id TEXT NOT NULL, expires REAL NOT NULL);
                CREATE TABLE IF NOT EXISTS profiles
                  (id TEXT PRIMARY KEY, owner TEXT NOT NULL, metadata TEXT NOT NULL,
                   secret BLOB NOT NULL, revision INTEGER NOT NULL);
            ''')
        os.chmod(self.path, 0o600)
        if not self.has_users():
            private_file(self.root / 'setup-token', secrets.token_urlsafe(32) + '\n')

    @contextmanager
    def db(self):
        connection = sqlite3.connect(str(self.path), timeout=20)
        connection.row_factory = sqlite3.Row
        try:
            with connection:
                yield connection
        finally:
            connection.close()

    def has_users(self):
        with self.db() as db:
            return db.execute('SELECT 1 FROM users LIMIT 1').fetchone() is not None

    @staticmethod
    def password_hash(password):
        if not isinstance(password, str) or not 5 <= len(password) <= 1024:
            raise AccessError(400, '密码长度需要为 5–1024 个字符。')
        salt = secrets.token_bytes(16)
        digest = hashlib.scrypt(password.encode(), salt=salt, n=16384, r=8, p=1)
        return base64.b64encode(salt + digest).decode()

    @staticmethod
    def check_password(password, encoded):
        if not isinstance(password, str) or len(password) > 1024:
            return False
        blob = base64.b64decode(encoded)
        actual = hashlib.scrypt(password.encode(), salt=blob[:16], n=16384, r=8, p=1)
        return hmac.compare_digest(actual, blob[16:])

    def create_user(self, username, password, actor=None, setup_token=None):
        if not isinstance(username, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.@-]{1,79}', username):
            raise AccessError(400, '用户名需要为 2–80 位字母、数字或 _ . @ -。')
        encoded = self.password_hash(password)
        with self.lock, self.db() as db:
            db.execute('BEGIN IMMEDIATE')
            first = db.execute('SELECT 1 FROM users LIMIT 1').fetchone() is None
            if first:
                token_path = self.root / 'setup-token'
                expected = token_path.read_text().strip() if token_path.exists() else ''
                if not expected or not isinstance(setup_token, str) or not hmac.compare_digest(expected, setup_token):
                    raise AccessError(403, '首次设置需要服务器上的 setup-token。')
            elif not actor or not actor.get('admin'):
                raise AccessError(403, '只有管理员可以创建账号。')
            user = dict(id=uuid.uuid4().hex, username=username, admin=first)
            try:
                db.execute('INSERT INTO users VALUES (?,?,?,?)',
                           (user['id'], username, encoded, int(first)))
            except sqlite3.IntegrityError:
                raise AccessError(409, '用户名已存在。') from None
        if first:
            (self.root / 'setup-token').unlink(missing_ok=True)
        return user

    def login(self, username, password, remote=''):
        identity = str(username).casefold()[:80] + ':' + remote
        now = time.time()
        with self.lock:
            self.failures = {k: v for k, v in self.failures.items() if v[0] > now - 600}
            failure = self.failures.get(identity, (now, 0))
            if failure[1] >= 8 or len(self.failures) > 2048:
                raise AccessError(429, '登录尝试过多，请稍后再试。')
            with self.db() as db:
                row = db.execute('SELECT * FROM users WHERE username=?', (str(username)[:80],)).fetchone()
                # Perform the same password work for unknown users.
                encoded = row['password'] if row else base64.b64encode(b'\0' * 80).decode()
                if not self.check_password(password, encoded):
                    self.failures[identity] = (failure[0], failure[1] + 1)
                    raise AccessError(401, '用户名或密码不正确。')
                self.failures.pop(identity, None)
                token = secrets.token_urlsafe(32)
                db.execute('DELETE FROM sessions WHERE expires<?', (now,))
                db.execute('INSERT INTO sessions VALUES (?,?,?)',
                           (hashlib.sha256(token.encode()).hexdigest(), row['id'], now + self.SESSION_SECONDS))
                return dict(id=row['id'], username=row['username'], admin=bool(row['admin'])), token

    @staticmethod
    def cookie_token(header):
        try:
            cookies = SimpleCookie()
            cookies.load(header or '')
            return cookies['spx_session'].value if 'spx_session' in cookies else ''
        except Exception:
            return ''

    def user(self, cookie):
        token = self.cookie_token(cookie)
        if not token or len(token) > 256:
            return None
        with self.db() as db:
            row = db.execute('''SELECT u.id,u.username,u.admin FROM users u JOIN sessions s
                ON u.id=s.user_id WHERE s.digest=? AND s.expires>?''',
                (hashlib.sha256(token.encode()).hexdigest(), time.time())).fetchone()
        return dict(row, admin=bool(row['admin'])) if row else None

    def logout(self, cookie):
        with self.db() as db:
            db.execute('DELETE FROM sessions WHERE digest=?',
                       (hashlib.sha256(self.cookie_token(cookie).encode()).hexdigest(),))

    def change_password(self, user, old, new):
        encoded = self.password_hash(new)
        with self.db() as db:
            row = db.execute('SELECT password FROM users WHERE id=?', (user['id'],)).fetchone()
            if not row or not self.check_password(old, row['password']):
                raise AccessError(403, '当前密码不正确。')
            db.execute('UPDATE users SET password=? WHERE id=?', (encoded, user['id']))
            db.execute('DELETE FROM sessions WHERE user_id=?', (user['id'],))

    def vault(self):
        from cryptography.fernet import Fernet
        key_path = self.root / 'credentials.key'
        if not key_path.exists():
            with self.db() as db:
                if db.execute('SELECT 1 FROM profiles LIMIT 1').fetchone():
                    raise AccessError(503, '凭据加密密钥缺失，请恢复完整数据卷备份。')
        private_file(key_path, Fernet.generate_key().decode() + '\n')
        return Fernet(key_path.read_bytes().strip())

    @staticmethod
    def validate_endpoint(value):
        allowed = {'api.air-inside.nvidia.com', 'api.dsx-air.nvidia.com'}
        allowed.update(x.strip().lower() for x in os.environ.get('SPX_AIR_API_HOSTS', '').split(',') if x.strip())
        if not isinstance(value, str):
            raise AccessError(400, 'AIR API 地址无效。')
        url = urlsplit(value)
        if (url.scheme != 'https' or url.hostname not in allowed or url.username or url.password
                or url.query or url.fragment or url.port not in (None, 443)
                or url.path.rstrip('/') not in ('', '/api', '/api/v3')):
            raise AccessError(400, 'AIR API 需要使用允许的 HTTPS 地址；自定义主机需配置 SPX_AIR_API_HOSTS。')
        return value.rstrip('/')

    def profiles(self, user):
        with self.db() as db:
            rows = db.execute('SELECT * FROM profiles WHERE owner=? ORDER BY rowid DESC', (user['id'],)).fetchall()
        return [dict({'simulation_owner': '', **json.loads(r['metadata'])}, id=r['id'], revision=r['revision'],
                     has_api_key=True) for r in rows]

    def profile(self, user, profile_id, reveal=False):
        with self.db() as db:
            row = db.execute('SELECT * FROM profiles WHERE id=? AND owner=?', (profile_id, user['id'])).fetchone()
        if not row:
            raise AccessError(404, 'AIR Profile 不存在。')
        data = dict({'simulation_owner': '', **json.loads(row['metadata'])},
                    id=row['id'], revision=row['revision'], has_api_key=True)
        if reveal:
            data.update(json.loads(self.vault().decrypt(row['secret'])))
        return data

    def save_profile(self, user, payload, profile_id=None):
        if not isinstance(payload, dict) or set(payload) - set(self.PUBLIC_FIELDS + self.SECRET_FIELDS + ('revision',)):
            raise AccessError(400, 'AIR Profile 参数不正确。')
        with self.lock:
            old = self.profile(user, profile_id, reveal=True) if profile_id else {}
            if old and payload.get('revision') != old['revision']:
                raise AccessError(409, 'Profile 已更新，请刷新后重试。')
            defaults = dict(name='', api_url='https://api.air-inside.nvidia.com/api', organization='', simulation_owner='',
                switch_image='cumulus-vx-5.18.3', host_image='generic/ubuntu2204',
                oob_username='ubuntu', switch_username='cumulus', host_username='ubuntu')
            metadata = {k: payload.get(k, old.get(k, v)) for k, v in defaults.items()}
            for k, value in metadata.items():
                if not isinstance(value, str) or len(value) > 300 or any(ord(c) < 32 for c in value):
                    raise AccessError(400, 'Profile 字段必须为不超过 300 字符的单行文本。')
            if not metadata['name'].strip():
                raise AccessError(400, '请输入 Profile 名称。')
            metadata['simulation_owner'] = metadata['simulation_owner'].strip()
            metadata['api_url'] = self.validate_endpoint(metadata['api_url'])
            for field in ('oob_username', 'switch_username', 'host_username'):
                if not re.fullmatch(r'[a-z_][a-z0-9_-]{0,31}', metadata[field]):
                    raise AccessError(400, 'SSH 用户名需要为有效的 Linux 用户名。')
            initialize = payload.get('initialize_access', old.get('initialize_access', False))
            if type(initialize) is not bool:
                raise AccessError(400, '登录初始化开关必须为布尔值。')
            metadata['initialize_access'] = initialize
            secret = {}
            for k in self.SECRET_FIELDS:
                value = payload.get(k)
                if value is not None and (not isinstance(value, str) or len(value) > 32768):
                    raise AccessError(400, 'AIR 凭据格式不正确。')
                secret[k] = value if value else old.get(k, '')
            if not secret['api_key'] or '\n' in secret['api_key'] or '\r' in secret['api_key']:
                raise AccessError(400, '请输入有效的 AIR API Key。')
            if secret['ssh_private_key']:
                from .air_runtime import load_private_key
                load_private_key(secret['ssh_private_key'], secret['ssh_passphrase'])
            metadata['has_ssh_key'] = bool(secret['ssh_private_key'])
            metadata['has_ssh_passwords'] = all(secret[k] for k in ('oob_password','switch_password','host_password'))
            # Display, Owner filtering and SSH edits do not change API authentication.
            if (old.get('connection_test') and secret['api_key'] == old.get('api_key')
                    and all(metadata[k] == old.get(k) for k in ('api_url', 'organization'))):
                metadata['connection_test'] = old['connection_test']
            encrypted = self.vault().encrypt(json.dumps(secret).encode())
            profile_id = profile_id or uuid.uuid4().hex
            revision = old.get('revision', 0) + 1
            with self.db() as db:
                db.execute('INSERT OR REPLACE INTO profiles VALUES (?,?,?,?,?)',
                    (profile_id, user['id'], json.dumps(metadata), encrypted, revision))
            return self.profile(user, profile_id)

    def record_profile_test(self, user, profile_id, revision, result):
        """Save a safe summary without changing the revision or overwriting newer settings."""
        with self.lock, self.db() as db:
            row = db.execute('SELECT metadata,revision FROM profiles WHERE id=? AND owner=?',
                             (profile_id, user['id'])).fetchone()
            if not row or row['revision'] != revision:
                return False
            metadata = json.loads(row['metadata'])
            metadata['connection_test'] = result
            db.execute('UPDATE profiles SET metadata=? WHERE id=? AND owner=? AND revision=?',
                       (json.dumps(metadata), profile_id, user['id'], revision))
            return True

    def delete_profile(self, user, profile_id):
        self.profile(user, profile_id)
        with self.db() as db:
            db.execute('DELETE FROM profiles WHERE id=? AND owner=?', (profile_id, user['id']))
        return dict(deleted=True, id=profile_id)
