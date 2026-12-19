"""Transactional Cluster registry with append-only, reproducible design revisions."""
import contextlib
import datetime as dt
import json
from pathlib import Path
import re
import sqlite3
import uuid

import yaml
from .yaml_input import UniqueKeyLoader


class ClusterError(ValueError):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


class ClusterStore:
    def __init__(self, filename):
        self.filename = Path(filename).resolve()
        self.filename.parent.mkdir(parents=True, exist_ok=True)
        with self.connection() as db:
            db.executescript('''
                CREATE TABLE IF NOT EXISTS clusters (
                    id TEXT PRIMARY KEY, name TEXT NOT NULL, name_key TEXT NOT NULL UNIQUE,
                    description TEXT NOT NULL, revision INTEGER NOT NULL,
                    created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS revisions (
                    cluster_id TEXT NOT NULL REFERENCES clusters(id), revision INTEGER NOT NULL,
                    name TEXT NOT NULL, description TEXT NOT NULL, yaml TEXT NOT NULL,
                    summary TEXT NOT NULL, created_at TEXT NOT NULL, restored_from INTEGER,
                    PRIMARY KEY (cluster_id, revision));
                CREATE TABLE IF NOT EXISTS deleted_clusters (id TEXT PRIMARY KEY);
            ''')

    @contextlib.contextmanager
    def connection(self):
        db = sqlite3.connect(self.filename, timeout=10)
        db.row_factory = sqlite3.Row
        db.execute('PRAGMA foreign_keys=ON')
        try:
            with db:
                yield db
        finally:
            db.close()

    @staticmethod
    def identity(cluster_id):
        if not isinstance(cluster_id, str) or not re.fullmatch('[a-f0-9]{32}', cluster_id):
            raise ClusterError(404, 'Cluster 不存在')
        return cluster_id

    @staticmethod
    def metadata(name, description):
        if not isinstance(name, str) or not 1 <= len(name.strip()) <= 80:
            raise ValueError('Cluster 名称必须为 1–80 个字符')
        if any(ord(c) < 32 or ord(c) == 127 for c in name):
            raise ValueError('Cluster 名称不能包含换行或控制字符')
        if not isinstance(description, str) or len(description) > 2000:
            raise ValueError('Cluster 说明必须为不超过 2000 个字符的文本')
        return name.strip(), description.strip()

    @staticmethod
    def version(number):
        if type(number) is not int or number < 1:
            raise ValueError('revision 必须为正整数')
        return number

    def _head(self, db, cluster_id):
        self.identity(cluster_id)
        row = db.execute('SELECT * FROM clusters WHERE id=?', (cluster_id,)).fetchone()
        if row is None:
            raise ClusterError(404, 'Cluster 不存在')
        return row

    @staticmethod
    def _result(row, full=True):
        result = dict(row)
        result['summary'] = json.loads(result['summary'])
        if full:
            result['config'] = yaml.load(result['yaml'], Loader=UniqueKeyLoader)
        else:
            result.pop('yaml', None)
        return result

    @staticmethod
    def _insert_revision(db, cluster_id, revision, name, description, result, stamp, restored_from=None):
        db.execute('INSERT INTO revisions VALUES (?,?,?,?,?,?,?,?)',
                   (cluster_id, revision, name, description, result['yaml'],
                    json.dumps(result['summary'], ensure_ascii=False), stamp, restored_from))

    def create(self, name, description, result):
        name, description = self.metadata(name, description)
        cluster_id = uuid.uuid4().hex
        stamp = dt.datetime.now(dt.timezone.utc).isoformat()
        try:
            with self.connection() as db:
                db.execute('INSERT INTO clusters VALUES (?,?,?,?,?,?,?)',
                           (cluster_id, name, name.casefold(), description, 1, stamp, stamp))
                self._insert_revision(db, cluster_id, 1, name, description, result, stamp)
        except sqlite3.IntegrityError as error:
            raise ClusterError(409, '已有同名 Cluster，请使用其他名称') from error
        return self.get(cluster_id, 1)

    def list(self):
        with self.connection() as db:
            rows = db.execute('''SELECT c.id, c.name, c.description, c.revision,
                c.created_at, c.updated_at, r.summary FROM clusters c JOIN revisions r
                ON r.cluster_id=c.id AND r.revision=c.revision
                ORDER BY c.updated_at DESC, c.id''').fetchall()
        return [self._result(row, full=False) for row in rows]

    def get(self, cluster_id, revision=None):
        with self.connection() as db:
            head = self._head(db, cluster_id)
            version = head['revision'] if revision is None else self.version(revision)
            row = db.execute('SELECT * FROM revisions WHERE cluster_id=? AND revision=?',
                             (cluster_id, version)).fetchone()
            if row is None:
                raise ClusterError(404, '规划版本不存在')
            result = self._result(row)
            result.update(id=cluster_id, head_revision=head['revision'], updated_at=head['updated_at'])
            return result

    def revisions(self, cluster_id):
        with self.connection() as db:
            self._head(db, cluster_id)
            rows = db.execute('SELECT * FROM revisions WHERE cluster_id=? ORDER BY revision DESC',
                              (cluster_id,)).fetchall()
        return [self._result(row, full=False) for row in rows]

    def ensure_exists(self, cluster_id):
        with self.connection() as db:
            self._head(db, cluster_id)

    def deleted_ids(self):
        with self.connection() as db:
            return {row['id'] for row in db.execute('SELECT id FROM deleted_clusters')}

    def deletion_info(self, cluster_id):
        with self.connection() as db:
            db.execute('BEGIN')
            head = self._head(db, cluster_id)
            versions = db.execute('SELECT COUNT(*) FROM revisions WHERE cluster_id=?',
                                  (cluster_id,)).fetchone()[0]
        return dict(id=cluster_id, name=head['name'], revision=head['revision'], versions=versions)

    def delete(self, cluster_id, base_revision):
        self.version(base_revision)
        with self.connection() as db:
            db.execute('BEGIN IMMEDIATE')
            head = self._head(db, cluster_id)
            if head['revision'] != base_revision:
                raise ClusterError(409, '集群已有新版本，请重新打开删除确认。')
            # A tombstone lets startup finish file cleanup if the process stops
            # after this transaction but before all job directories are removed.
            db.execute('INSERT INTO deleted_clusters VALUES (?)', (cluster_id,))
            db.execute('DELETE FROM revisions WHERE cluster_id=?', (cluster_id,))
            db.execute('DELETE FROM clusters WHERE id=?', (cluster_id,))

    def save(self, cluster_id, name, description, result, base_revision, restored_from=None):
        name, description = self.metadata(name, description)
        self.version(base_revision)
        stamp = dt.datetime.now(dt.timezone.utc).isoformat()
        try:
            with self.connection() as db:
                db.execute('BEGIN IMMEDIATE')
                head = self._head(db, cluster_id)
                if head['revision'] != base_revision:
                    raise ClusterError(409, 'Cluster 已有新版本，请重新打开后再保存；当前页面的输入仍保留')
                previous = db.execute('SELECT yaml FROM revisions WHERE cluster_id=? AND revision=?',
                                      (cluster_id, base_revision)).fetchone()
                if (restored_from is None and head['name'] == name and
                        head['description'] == description and previous['yaml'] == result['yaml']):
                    number = base_revision
                else:
                    number = base_revision + 1
                    db.execute('UPDATE clusters SET name=?,name_key=?,description=?,revision=?,updated_at=? WHERE id=?',
                               (name, name.casefold(), description, number, stamp, cluster_id))
                    self._insert_revision(db, cluster_id, number, name, description, result, stamp, restored_from)
        except sqlite3.IntegrityError as error:
            raise ClusterError(409, '已有同名 Cluster，请使用其他名称') from error
        return self.get(cluster_id, number)

    def restore(self, cluster_id, revision, base_revision):
        old = self.get(cluster_id, self.version(revision))
        return self.save(cluster_id, old['name'], old['description'], old,
                         base_revision, restored_from=revision)
