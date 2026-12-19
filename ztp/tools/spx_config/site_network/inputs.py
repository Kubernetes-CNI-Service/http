"""Freeze a site workbook and the group/validation settings used to compile it."""
import base64
import binascii
from pathlib import Path
import re
from zipfile import BadZipFile, ZipFile
import xml.etree.ElementTree as ET

import yaml

from ..yaml_input import UniqueKeyLoader

MAX_WORKBOOK = 20 * 1024 * 1024
MAX_TEXT = 128 * 1024
UPLOAD_BODY_LIMIT = ((MAX_WORKBOOK + 2) // 3) * 4 + 4 * MAX_TEXT


def prepare_upload(payload):
    if not isinstance(payload, dict) or set(payload) - {'site', 'filename', 'workbook', 'group_contract', 'settings'}:
        raise ValueError('请上传站点名称、Inventory Input.xlsx 及可选的站点文件。')
    site = payload.get('site', '')
    filename = payload.get('filename')
    if (not isinstance(filename, str) or len(filename) > 255 or not filename.lower().endswith('.xlsx')
            or any(ch in filename for ch in ('/', '\\', '\x00', '\r', '\n'))):
        raise ValueError('请上传 Inventory Input.xlsx 工作簿。')
    encoded = payload.get('workbook')
    if not isinstance(encoded, str) or not encoded or len(encoded) > ((MAX_WORKBOOK + 2) // 3) * 4:
        raise ValueError('Excel 文件需为不超过 20 MiB 的 .xlsx。')
    try:
        workbook = base64.b64decode(encoded, validate=True)
    except (binascii.Error, ValueError) as error:
        raise ValueError('无法读取上传的 Inventory 工作簿。') from error
    if not workbook or len(workbook) > MAX_WORKBOOK:
        raise ValueError('Excel 文件需为不超过 20 MiB 的 .xlsx。')
    return site, filename, {'Inventory Input.xlsx': workbook, **prepare_settings(
        site, payload.get('group_contract', ''), payload.get('settings', ''))}


def prepare_settings(site, group_contract, settings):
    if not isinstance(site, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,79}', site):
        raise ValueError('站点名称须为 1–80 个字符，仅接受字母、数字、点、连字符和下划线。')
    for value in (group_contract, settings):
        if not isinstance(value, str) or len(value.encode('utf-8')) > MAX_TEXT:
            raise ValueError('站点文件需为不超过 128 KiB 的文本。')
    contract = group_contract or Path(__file__).with_name('inventory.ini').read_text(encoding='utf-8')
    try:
        if any(isinstance(token, yaml.tokens.AliasToken) for token in yaml.scan(settings, Loader=UniqueKeyLoader)):
            raise ValueError('cluster.yaml 不支持 YAML alias。')
        config = yaml.load(settings, Loader=UniqueKeyLoader) if settings.strip() else {}
    except yaml.YAMLError as error:
        raise ValueError('cluster.yaml 不是有效的 YAML 文件。') from error
    if not isinstance(config, dict):
        raise ValueError('cluster.yaml 顶层必须为映射。')
    defaults = config.get('defaults', {})
    validation = config.get('validation', {})
    if not isinstance(defaults, dict) or not isinstance(validation, dict):
        raise ValueError('cluster.yaml 的 defaults 和 validation 必须为映射。')
    peer_port = defaults.get('description_include_peer_port', False)
    if type(peer_port) is not bool:
        raise ValueError('description_include_peer_port 必须为 true 或 false。')
    exceptions = {key: validation.get(key, {}) for key in ('external_ports', 'external_interfaces')}
    if any(not isinstance(value, dict) or any(not isinstance(item, dict) for item in value.values())
           for value in exceptions.values()):
        raise ValueError('站点校验例外必须按设备填写。')
    # The original source paths refer to the author's local directory. The
    # Web snapshot uses only files supplied with this task and fixed paths.
    snapshot = {'cluster': {'name': site}, 'defaults': {'description_include_peer_port': peer_port},
                'validation': exceptions}
    return {'inventory.ini': contract.lstrip('\ufeff').encode('utf-8'),
            'cluster.yaml': yaml.safe_dump(snapshot).encode('utf-8')}


def check_workbook(path):
    """Bound archive expansion and worksheet coordinates before parsing Excel."""
    try:
        with ZipFile(path) as archive:
            items = archive.infolist()
            if len(items) > 2000 or sum(item.file_size for item in items) > 128 * 1024 * 1024:
                raise ValueError('Excel 解压后的内容过大。')
            for name in archive.namelist():
                if not name.startswith('xl/worksheets/') or not name.endswith('.xml'):
                    continue
                with archive.open(name) as stream:
                    for event, node in ET.iterparse(stream, events=('start', 'end')):
                        if event == 'end':
                            node.clear()
                        elif node.tag.endswith('}row') and int(node.get('r', '1')) > 100000:
                            raise ValueError('Excel 表格范围过大。')
                        elif node.tag.endswith('}c'):
                            ref = re.fullmatch(r'([A-Z]+)([0-9]+)', node.get('r', ''))
                            if ref:
                                column = 0
                                for letter in ref.group(1):
                                    column = column * 26 + ord(letter) - 64
                                if column > 256 or int(ref.group(2)) > 100000:
                                    raise ValueError('Excel 表格范围过大。')
    except (BadZipFile, ET.ParseError, OSError, RuntimeError, NotImplementedError) as error:
        raise ValueError('无法读取上传的 Inventory 工作簿。') from error
