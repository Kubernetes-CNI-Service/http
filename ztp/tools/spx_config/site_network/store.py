"""Independent registry of versioned site Fabric plans."""
from contextlib import contextmanager
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
import uuid

from .design import ID_RE, blank_plan, normalise_plan, site_settings
from .fields import validate_cell
from .planning import reconcile_names
from .site_templates import builtins, pin, structure, valid_name


class SiteError(ValueError):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def revision_number(value):
    if type(value) is not int or not 1 <= value <= 2147483647:
        raise ValueError('站点版本号不正确。')
    return value


class SiteStore:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with self.connection() as db:
            db.executescript('''
                CREATE TABLE IF NOT EXISTS sites (
                    id TEXT PRIMARY KEY, name TEXT COLLATE NOCASE NOT NULL UNIQUE,
                    revision INTEGER NOT NULL, updated_at TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS revisions (
                    id TEXT NOT NULL REFERENCES sites(id), revision INTEGER NOT NULL,
                    name TEXT NOT NULL, plan TEXT NOT NULL, created_at TEXT NOT NULL,
                    PRIMARY KEY(id, revision));
                CREATE TABLE IF NOT EXISTS site_counts (
                    id TEXT PRIMARY KEY, revision INTEGER NOT NULL,
                    devices INTEGER NOT NULL, links INTEGER NOT NULL, vlans INTEGER NOT NULL, vrfs INTEGER NOT NULL,
                    FOREIGN KEY(id, revision) REFERENCES revisions(id, revision) ON DELETE CASCADE);
                CREATE TABLE IF NOT EXISTS template_revisions (
                    id TEXT NOT NULL, revision INTEGER NOT NULL, name TEXT COLLATE NOCASE NOT NULL,
                    structure TEXT NOT NULL, PRIMARY KEY(id, revision), UNIQUE(name, revision));
            ''')
            # Backfill only current plans from older databases, one plan at a time.
            db.execute('BEGIN IMMEDIATE')
            missing = db.execute('SELECT id, revision FROM sites EXCEPT SELECT id, revision FROM site_counts').fetchall()
            for site_id, revision in missing:
                row = db.execute('SELECT plan FROM revisions WHERE id=? AND revision=?', (site_id, revision)).fetchone()
                self._record_counts(db, site_id, revision, json.loads(row['plan']))

    @contextmanager
    def connection(self):
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        db.execute('PRAGMA foreign_keys=ON')
        try:
            with db:
                yield db
        finally:
            db.close()

    @staticmethod
    def _record_counts(db, site_id, revision, plan):
        tables = plan['tables']
        counts = [len(tables[name]['rows']) for name in ('Devices', 'P2P', 'VLAN', 'VRF Catalog')]
        db.execute('INSERT OR REPLACE INTO site_counts (id, revision, devices, links, vlans, vrfs) VALUES (?,?,?,?,?,?)',
                   (site_id, revision, *counts))

    def list(self, *, include_counts=False):
        with self.connection() as db:
            if not include_counts:
                return [dict(row) for row in db.execute('SELECT * FROM sites ORDER BY updated_at DESC, id')]
            rows = db.execute('''SELECT s.id, s.name, s.revision, s.updated_at, c.devices, c.links, c.vlans, c.vrfs
                FROM sites s JOIN site_counts c USING (id, revision) ORDER BY s.updated_at DESC, s.id''')
            return [dict(id=r['id'], name=r['name'], revision=r['revision'], updated_at=r['updated_at'],
                         counts={key: r[key] for key in ('devices', 'links', 'vlans', 'vrfs')}) for r in rows]

    @staticmethod
    def _find(db, site_id):
        if not isinstance(site_id, str) or not ID_RE.fullmatch(site_id):
            raise SiteError(404, '站点不存在。')
        site = db.execute('SELECT * FROM sites WHERE id=?', (site_id,)).fetchone()
        if site is None:
            raise SiteError(404, '站点不存在。')
        return site

    def get(self, site_id, revision=None):
        with self.connection() as db:
            head = self._find(db, site_id)['revision']
            version = head if revision is None else revision_number(revision)
            row = db.execute('SELECT * FROM revisions WHERE id=? AND revision=?', (site_id, version)).fetchone()
            if row is None:
                raise SiteError(404, '站点版本不存在。')
            result = dict(row)
            result.update(plan=json.loads(result['plan']), head_revision=head)
            return result

    def revisions(self, site_id):
        with self.connection() as db:
            self._find(db, site_id)
            return [dict(row) for row in db.execute('''SELECT id, revision, name, created_at FROM revisions
                WHERE id=? ORDER BY revision DESC''', (site_id,))]

    def templates(self):
        with self.connection() as db:
            saved = [dict(row) for row in db.execute(
                'SELECT id, name, MAX(revision) AS revision FROM template_revisions GROUP BY id ORDER BY name')]
        return [pin(item) for item in builtins()] + saved

    def template(self, template_id, revision=None):
        for template in builtins():
            if template_id == template['id'] and revision in (None, 1):
                return template
        if not isinstance(template_id, str) or not ID_RE.fullmatch(template_id):
            raise SiteError(404, '模板版本不存在。')
        with self.connection() as db:
            if revision is None:
                row = db.execute('SELECT * FROM template_revisions WHERE id=? ORDER BY revision DESC LIMIT 1',
                                 (template_id,)).fetchone()
            else:
                row = db.execute('SELECT * FROM template_revisions WHERE id=? AND revision=?',
                                 (template_id, revision_number(revision))).fetchone()
        if row is None:
            raise SiteError(404, '模板版本不存在。')
        return {**dict(row), 'structure': json.loads(row['structure'])}

    def save_template(self, name, plan):
        name = valid_name(name)
        if name.lower() in ('denver', 'tainan'):
            raise SiteError(409, '此名称已用于内置模板。')
        definition = json.dumps(structure(plan), ensure_ascii=False, sort_keys=True)
        with self.connection() as db:
            db.execute('BEGIN IMMEDIATE')
            prior = db.execute('SELECT * FROM template_revisions WHERE name=? ORDER BY revision DESC LIMIT 1',
                               (name,)).fetchone()
            if prior and prior['structure'] == definition:
                return pin(dict(prior))
            key, version = (prior['id'], prior['revision'] + 1) if prior else (uuid.uuid4().hex, 1)
            if prior:
                name = prior['name']
            db.execute('INSERT INTO template_revisions VALUES (?, ?, ?, ?)', (key, version, name, definition))
        return dict(id=key, revision=version, name=name)

    def save(self, name, plan=None, site_id=None, base_revision=None):
        if plan is None and site_id is None:
            plan = blank_plan()
        normalise_plan(plan)
        site_settings(plan, name)
        stamp = datetime.now(timezone.utc).isoformat()
        try:
            with self.connection() as db:
                db.execute('BEGIN IMMEDIATE')
                if site_id is None:
                    text = json.dumps(plan, ensure_ascii=False, sort_keys=True, allow_nan=False)
                    site_id, version = uuid.uuid4().hex, 1
                    db.execute('INSERT INTO sites VALUES (?, ?, ?, ?)', (site_id, name, version, stamp))
                else:
                    head = self._find(db, site_id)
                    if head['revision'] != revision_number(base_revision):
                        raise SiteError(409, '站点已有更新，请重新打开后再保存。')
                    prior = db.execute('SELECT plan FROM revisions WHERE id=? AND revision=?',
                                       (site_id, head['revision'])).fetchone()['plan']
                    old = json.loads(prior)
                    changed = set()
                    for sheet, table in plan['tables'].items():
                        prior_rows = {r['id']: r['data'] for r in old['tables'].get(sheet, {}).get('rows', ())}
                        for row in table['rows']:
                            original = prior_rows.get(row['id'], {})
                            for column, value in list(row['data'].items()):
                                if column not in original or original[column] != value:
                                    changed.add((sheet, row['id'], column))
                                    normalized = validate_cell(sheet, column, value)
                                    if normalized is None:
                                        row['data'].pop(column, None)
                                    else:
                                        row['data'][column] = normalized
                    reconcile_names(old, plan, changed)
                    text = json.dumps(plan, ensure_ascii=False, sort_keys=True, allow_nan=False)
                    if head['name'] == name and prior == text:
                        version = head['revision']
                        return self.get(site_id, version)
                    version = head['revision'] + 1
                    db.execute('UPDATE sites SET name=?, revision=?, updated_at=? WHERE id=?',
                               (name, version, stamp, site_id))
                db.execute('INSERT INTO revisions VALUES (?, ?, ?, ?, ?)', (site_id, version, name, text, stamp))
                self._record_counts(db, site_id, version, plan)
        except sqlite3.IntegrityError as error:
            raise SiteError(409, '已有同名站点。') from error
        return self.get(site_id, version)
