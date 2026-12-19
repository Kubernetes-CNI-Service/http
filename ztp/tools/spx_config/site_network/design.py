"""Site-plan tables shared by the Web editor, compiler input and Excel LLD."""
from datetime import date, time
from io import BytesIO
import math
from pathlib import Path
import re
import tempfile
import uuid
from copy import deepcopy

from openpyxl import Workbook, load_workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter
from openpyxl.utils.exceptions import InvalidFileException
import yaml

from .engine import HEADERS, SHEETS
from .fields import ALIASES, TABLES, worksheet_name, validate_cell
from .planning import materialize, reconcile_names, validate_planning
from .inputs import check_workbook, prepare_settings, prepare_upload


WORKBOOK = 'Inventory Input.xlsx'
ROW_ID = '_SPX Row ID'
META = '_SPX Site'
ID_RE = re.compile(r'[a-f0-9]{32}')


def blank_plan():
    tables = {name: {'columns': list(cols), 'rows': []} for name, cols in TABLES.items()}
    tables['BGP']['rows'].append({'id': uuid.uuid4().hex, 'data': {'BGP Profile': 'LOCAL', 'EVPN AF': False}})
    return {'tables': tables, 'group_contract': Path(__file__).with_name('inventory.ini').read_text(encoding='utf-8'),
            'settings': {}}


def normalise_plan(plan):
    required = {'tables', 'group_contract', 'settings'}
    if not isinstance(plan, dict) or not required <= set(plan) <= required | {'planning'}:
        raise ValueError('站点规划格式不正确。')
    tables = plan['tables']
    if not isinstance(tables, dict) or not SHEETS.issubset(tables) or len(tables) > 32:
        raise ValueError('站点规划缺少 Inventory 表。')
    if not isinstance(plan['settings'], dict):
        raise ValueError('站点设置必须为映射。')
    if 'planning' in plan:
        validate_planning(plan['planning'])
    names = {META.casefold(), 'summary'}
    for name, table in tables.items():
        if (not isinstance(name, str) or not name.strip() or name.casefold() in names or
                len(name) > 31 or re.search(r'[\[\]:*?/\\]', name)):
            raise ValueError('工作表名称不正确。')
        names.add(name.casefold())
        if not isinstance(table, dict) or set(table) != {'columns', 'rows'}:
            raise ValueError(f'{name} 表结构不正确。')
        columns, rows = table['columns'], table['rows']
        if (not isinstance(columns, list) or not 1 <= len(columns) <= 255 or
                any(not isinstance(c, str) or not c.strip() or c == ROW_ID or len(c) > 255 for c in columns) or
                len(set(columns)) != len(columns) or not HEADERS.get(name, set()).issubset(columns)):
            raise ValueError(f'{name} 列名不正确或缺少必填列。')
        if not isinstance(rows, list) or len(rows) > 99999:
            raise ValueError(f'{name} 行数超出范围。')
        seen, known = set(), set(columns)
        for row in rows:
            if (not isinstance(row, dict) or set(row) != {'id','data'} or not isinstance(row['id'], str) or
                    not ID_RE.fullmatch(row['id']) or row['id'] in seen or not isinstance(row['data'], dict) or
                    not row['data'].keys() <= known):
                raise ValueError(f'{name} 含无效或重复的行。')
            seen.add(row['id'])
            for value in row['data'].values():
                if (type(value) not in (type(None), bool, int, float, str) or
                        isinstance(value, float) and not math.isfinite(value) or
                        isinstance(value, str) and (len(value) > 32767 or re.search(r'[\x00-\x08\x0b\x0c\x0e-\x1f]', value))):
                    raise ValueError(f'{name} 含 Excel 无法保存的值。')
    return plan


def site_settings(plan, name):
    # Only the compiler-supported settings are kept. Workbook paths always
    # refer to the fixed filenames inside the job directory.
    return prepare_settings(name, plan['group_contract'], yaml.safe_dump(plan['settings'], allow_unicode=True))


def import_plan(payload):
    _, _, files = prepare_upload(payload)
    with tempfile.TemporaryDirectory(prefix='spx-site-import-') as directory:
        path = Path(directory) / WORKBOOK
        path.write_bytes(files[WORKBOOK])
        check_workbook(path)
        try:
            workbook = load_workbook(path, read_only=True, data_only=True, keep_links=False)
        except (InvalidFileException, OSError, KeyError) as error:
            raise ValueError('无法读取上传的 Inventory 工作簿。') from error
        try:
            meta = {}
            if META in workbook:
                sheet = workbook[META]
                if (sheet.max_row or 0) > 5 or sheet.max_column != 2:
                    raise ValueError('设计版 LLD 缺少来源信息。')
                meta = dict(sheet.values)
                if not {'site_id', 'revision'} <= meta.keys():
                    raise ValueError('设计版 LLD 缺少来源信息。')
            if not meta and not SHEETS <= set(workbook.sheetnames):
                raise ValueError('工作簿缺少 Inventory 表。请上传 Inventory 或设计版 LLD。')
            plan = blank_plan()
            plan.update(group_contract=files['inventory.ini'].decode(), settings=yaml.safe_load(files['cluster.yaml']))
            plan['settings'].pop('cluster', None)
            if meta:
                plan['tables'] = {}
            for sheet in workbook:
                if sheet.title in (META, 'Summary'):
                    continue
                if (sheet.max_row or 0) > 100000 or (sheet.max_column or 0) > 256:
                    raise ValueError('Excel 表格范围过大。')
                rows = iter(sheet.values)
                header = [v for v in next(rows, ())]
                while header and header[-1] is None:
                    header.pop()
                if sheet.title == 'README':
                    # README is documentation and its first row need not be a header.
                    continue
                index = header.index(ROW_ID) if meta and ROW_ID in header else None
                columns = [str(v) if v is not None else f'Column {i+1}' for i,v in enumerate(header) if i != index]
                if not columns:
                    continue
                values = []
                for raw in rows:
                    cells = {column: value.isoformat() if isinstance(value, (date, time)) else value
                             for column,value in zip(columns, (v for i,v in enumerate(raw) if i != index))
                             if value is not None}
                    if cells:
                        key = raw[index] if index is not None and index < len(raw) else None
                        row = {'id': key or uuid.uuid4().hex, 'data': cells}
                        if meta:
                            row['existing'] = bool(key)
                        values.append(row)
                name = ALIASES.get(sheet.title, sheet.title) if meta else sheet.title
                if meta and name in plan['tables']:
                    raise ValueError('工作簿包含重复的配置表。')
                plan['tables'][name] = {'columns': columns, 'rows': values}
            return {'plan': plan if meta else normalise_plan(plan), 'origin': meta}
        finally:
            workbook.close()


def merge_lld(current, incoming, baseline=None):
    result = deepcopy(current)
    explicit = set()
    baseline = baseline or current
    for name, source in incoming['tables'].items():
        if name not in result['tables']:
            raise ValueError(f'{name} 不属于此站点规划。')
        table = result['tables'][name]
        if not set(source['columns']) <= set(table['columns']):
            raise ValueError(f'{name} 包含未知字段。')
        by_id = {row['id']: row['data'] for row in table['rows']}
        original_rows = {row['id']: row['data'] for row in baseline['tables'].get(name, {}).get('rows', ())}
        seen = set()
        for row in source['rows']:
            key = row['id']
            if not isinstance(key, str) or not ID_RE.fullmatch(key) or key in seen:
                raise ValueError(f'{name} 含无效或重复的行。')
            seen.add(key)
            if key not in by_id:
                if row.get('existing'):
                    raise ValueError(f'{name} 含不存在的行 ID。')
                by_id[key] = {}
                table['rows'].append({'id': key, 'data': by_id[key]})
            data, original = by_id[key], original_rows.get(key, {})
            for column, raw in row['data'].items():
                if raw == original.get(column):
                    continue
                value = None if raw == '[[CLEAR]]' else validate_cell(name, column, raw)
                if value == data.get(column):
                    continue
                if original.get(column) != data.get(column):
                    raise ValueError(f'{name} 的 {column} 在 Web 草稿与 Excel 中同时修改。')
                explicit.add((name, key, column))
                if value is None:
                    data.pop(column, None)
                else:
                    data[column] = value
    reconcile_names(current, result, explicit)
    if 'planning' not in current:
        result.pop('planning', None)
    return normalise_plan(result)


def write_workbook(plan, stream, revision=None, customer=False):
    if not revision or customer:
        plan = materialize(plan, compiler=revision is None)
    book = Workbook()
    book.remove(book.active)
    if revision:
        summary = book.create_sheet('Summary')
        summary.append(['Site', revision['name']])
        summary.append(['Revision', revision['revision']])
        if not customer:
            summary.append(['Excel updates', 'Blank keeps the saved value. Enter [[CLEAR]] to clear an override.'])
        for name in ('Devices', 'P2P', 'VLAN', 'VRF'):
            summary.append([worksheet_name(name, True), len(plan['tables'][name]['rows'])])
    delivery_columns = {'Devices': ('Hostname','Group','Mgmt IP','Mgmt Gateway','Fabric Loopback','BGP ASN','Mgmt IPv6','Mgmt IPv6 Gateway'),
                        'P2P': ('A Device','A Port','Z Device','Z Port','Link Type','Port Profile'),
                        'VLAN': ('VLAN ID','Description','VRF','IP','VRR VIP','L2VNI'),
                        'VRF Catalog': ('VRF','L3VNI','VXLAN Interface')}
    line = Side(style='thin', color='DDE6DF')
    border = Border(bottom=line, right=line)
    for name, table in plan['tables'].items():
        if customer and name not in delivery_columns:
            continue
        columns = [c for c in delivery_columns[name] if c in table['columns']] if customer else table['columns']
        sheet = book.create_sheet(worksheet_name(name, delivery=bool(revision)))
        keys = revision and not customer
        sheet.append(columns + ([ROW_ID] if keys else []))
        for row in table['rows']:
            sheet.append([row['data'].get(c) for c in columns] + ([row['id']] if keys else []))
        for row in sheet:
            for cell in row:
                if isinstance(cell.value, str):
                    cell.data_type = 's'
                if revision:
                    cell.border = border
        if revision:
            if keys:
                sheet.auto_filter.ref = f'A1:{get_column_letter(len(columns))}{sheet.max_row}'
            else:
                sheet.auto_filter.ref = sheet.dimensions
            for cell in sheet[1]:
                cell.font = Font(name='Arial', size=10, bold=True, color='FFFFFF')
                cell.fill = PatternFill('solid', fgColor='26382D')
                cell.alignment = Alignment(vertical='center')
            for index, column in enumerate(columns, 1):
                sheet.column_dimensions[get_column_letter(index)].width = min(38, max(17, len(column) + 4))
            if keys:
                sheet.column_dimensions[get_column_letter(len(columns) + 1)].hidden = True
    if revision and not customer:
        meta = book.create_sheet(META)
        meta.append(['site_id', revision['id']])
        meta.append(['revision', revision['revision']])
        meta.sheet_state = 'hidden'
    book.save(stream)
    book.close()


def lld_bytes(revision, customer=False):
    stream = BytesIO()
    write_workbook(revision['plan'], stream, revision, customer)
    return stream.getvalue()
