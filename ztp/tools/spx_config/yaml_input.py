"""Safe YAML loader with duplicate-key and schema validation."""
from pathlib import Path

import yaml

from .inputs import Tenant, read_excel, spec_from_fabric
from .mac import MACSpec
from .target import DEFAULT_RA_VERSION


class UniqueKeyLoader(getattr(yaml, 'CSafeLoader', yaml.SafeLoader)):
    def construct_mapping(self, node, deep=False):
        keys = set()
        for key_node, _ in node.value:
            if key_node.tag == 'tag:yaml.org,2002:merge':
                raise ValueError('不支持 YAML merge key；公共参数请使用 defaults/roles/devices')
            key = self.construct_object(key_node, deep=deep)
            if not isinstance(key, str):
                raise ValueError(f'YAML 第 {key_node.start_mark.line + 1} 行：键必须为字符串')
            if key in keys:
                raise ValueError(f'YAML 第 {key_node.start_mark.line + 1} 行：重复参数 {key}')
            keys.add(key)
        return super().construct_mapping(node, deep=deep)


def read_yaml(filename):
    return parse_yaml(Path(filename).read_text(encoding='utf-8'), str(filename))


def parse_yaml(text, source='输入'):
    """Use the same YAML schema for file input and the local Web API."""
    try:
        data = yaml.load(text, Loader=UniqueKeyLoader)
    except yaml.YAMLError as error:
        raise ValueError(f'{source}：YAML 语法错误：{error}') from error
    return parse_document(data)


def parse_document(data):
    """Validate an already safely loaded document without reparsing YAML."""
    if not isinstance(data, dict):
        raise ValueError('YAML 顶层必须为映射')
    unknown = set(data) - {'schema_version', 'fabric', 'tenants', 'defaults', 'roles', 'devices', 'mac', 'naming'}
    if unknown:
        raise ValueError('YAML 未知字段：' + repr(unknown))
    version = data.get('schema_version', 1)
    if type(version) is not int or version != 1:
        raise ValueError('schema_version 必须为整数 1')
    if not isinstance(data.get('fabric'), dict):
        raise ValueError('fabric 必须为规模参数映射')
    pure_l3 = data['fabric'].get('network_mode') == 'pure_l3'
    rows = data.get('tenants', [] if pure_l3 else [{'name': 'tenant01'}])
    if not isinstance(rows, list) or (not rows and not pure_l3):
        raise ValueError('tenants 必须为非空列表')
    tenants = []
    for index, row in enumerate(rows):
        if not isinstance(row, dict) or set(row) - {'name', 'vni', 'default', 'host_start', 'host_end'}:
            raise ValueError(f'tenants[{index}] 字段不正确')
        if 'name' not in row:
            raise ValueError(f'tenants[{index}] 缺少 name')
        values = {'vni': 4001 + index, 'default': index == 0, **row}
        try:
            tenants.append(Tenant(**values))
        except ValueError as error:
            raise ValueError(f'tenants[{index}]：{error}') from error
    mac = MACSpec.from_mapping(data.get('mac', {}), ra_version=data['fabric'].get('ra_version', DEFAULT_RA_VERSION))
    return spec_from_fabric(data['fabric'], tenants, mac=mac, **{
        key: data.get(key, {}) for key in ('defaults', 'roles', 'devices', 'naming')})


def read_input(filename):
    extension = Path(filename).suffix.lower()
    if extension in ('.yaml', '.yml'):
        return read_yaml(filename)
    if extension == '.xlsx':
        return read_excel(filename)
    raise ValueError('输入扩展名必须为 .yaml、.yml 或 .xlsx')
