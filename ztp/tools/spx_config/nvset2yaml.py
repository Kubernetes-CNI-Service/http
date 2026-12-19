"""Convert complete nv set paths using the bundled writable Cumulus schema.

The converter never executes NVUE or a shell. It parses typed values and member
paths, then merges assignments in command order. Unknown paths fail explicitly.
"""
import copy
from functools import lru_cache
from importlib.resources import files
import ipaddress
import json
import math
import re
import shlex


class ConversionError(ValueError):
    pass


@lru_cache(maxsize=2)
def configuration_schema(series='5.18'):
    if series == '5.18':
        return json.loads(files('spx_config').joinpath('profiles/nvue-schema-5.18.json').read_text())['schema']
    if series != '5.19':
        raise ConversionError('公共 nv set 转换当前支持 Cumulus 5.18 / 5.19')
    # The public API browser currently publishes the 5.18 model. Extend its
    # shared grammar with the documented 5.19 paths used by this generator.
    schema = copy.deepcopy(configuration_schema('5.18'))
    root = schema['properties']
    root['router']['properties']['bfd']['properties']['offload-mode'] = {
        'type': 'string', 'enum': ['control-plane', 'kernel', 'hardware']}
    state = {'type': 'string', 'enum': ['enabled', 'disabled']}
    system = root['system']['properties']['telemetry']['properties']
    system['step-time-estimation'] = {'type': 'object', 'properties': {
        'batch-interval': {'type': 'integer', 'minimum': 90, 'maximum': 3600},
        'export': {'type': 'object', 'properties': {'state': state}}}}
    interface = root['interface']['additionalProperties']['properties']['telemetry']['properties']
    interface['step-time-estimation'] = {'type': 'object', 'properties': {'state': state}}
    return schema


def _scalar(text, schema):
    for union in ('anyOf', 'oneOf'):
        if union in schema:
            for option in schema[union]:
                try:
                    value = _scalar(text, option)
                    return _check(value, {key: val for key, val in schema.items() if key != union})
                except ConversionError:
                    pass
            raise ConversionError('参数值不符合 NVUE 类型或允许范围')
    kind = schema.get('type', 'string')
    if kind == 'integer':
        if not re.fullmatch(r'[+-]?[0-9]+', text):
            raise ConversionError('参数值必须为整数')
        value = int(text)
    elif kind == 'number':
        try:
            value = float(text)
            if not math.isfinite(value):
                raise ValueError
        except ValueError:
            raise ConversionError('参数值必须为有限数字') from None
    elif kind == 'boolean':
        if text not in ('on', 'off', 'true', 'false'):
            raise ConversionError('布尔参数必须为 on/off 或 true/false')
        value = text in ('on', 'true')
    elif kind == 'string':
        value = text
    else:
        raise ConversionError('此 NVUE 复合参数暂不支持转换，请拆成完整的单字段命令')
    return _check(value, schema)


def _check(value, schema):
    kind = schema.get('type')
    if kind == 'string' and not isinstance(value, str) or kind == 'integer' and type(value) is not int:
        raise ConversionError('参数值不符合 NVUE 类型')
    if 'enum' in schema and value not in schema['enum']:
        raise ConversionError('参数值不在 NVUE 允许的选项中')
    if isinstance(value, (int, float)) and type(value) is not bool:
        if 'minimum' in schema and value < schema['minimum'] or 'maximum' in schema and value > schema['maximum']:
            raise ConversionError('参数值超出 NVUE 允许范围')
    if isinstance(value, str):
        if len(value) < schema.get('minLength', 0) or len(value) > schema.get('maxLength', math.inf):
            raise ConversionError('参数长度超出 NVUE 允许范围')
        if 'pattern' in schema and not re.search(schema['pattern'], value):
            raise ConversionError('参数值不符合 NVUE 格式')
        format_name = schema.get('format')
        try:
            if format_name in ('ipv4', 'ipv6', 'ipv4-prefix', 'ipv6-prefix', 'ip-address', 'ip-prefix',
                               'dns-server-ip-address'):
                parsed = ipaddress.ip_interface(value) if 'prefix' in format_name else ipaddress.ip_address(value)
                if format_name.startswith('ipv4') and parsed.version != 4 or format_name.startswith('ipv6') and parsed.version != 6:
                    raise ValueError
            elif format_name == 'mac' and not re.fullmatch(r'(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}', value):
                raise ValueError
            elif format_name == 'integer' and not re.fullmatch(r'[0-9]+', value):
                raise ValueError
        except ValueError:
            raise ConversionError('参数值不符合 NVUE 地址格式') from None
    return value


def _formats(schema):
    result = {schema['format']} if 'format' in schema else set()
    for option in schema.get('anyOf', []) + schema.get('oneOf', []):
        result.update(_formats(option))
    return result


def expand_members(token, schema):
    """Expand numeric/interface ranges only, leaving hyphenated names intact."""
    formats = _formats(schema)
    ranged = bool(formats.intersection({'interface-name', 'interface-name-no-sub', 'integer'})) or schema.get('type') == 'integer'
    if not ranged:
        _scalar(token, schema)
        return [token]
    result, prefix = [], ''
    for part in token.split(','):
        if not part:
            raise ConversionError('NVUE 范围包含空成员')
        if prefix and re.match(r'^[0-9]', part):
            part = prefix + part
        match = re.fullmatch(r'(.*?)([0-9]+)-(?:\1)?([0-9]+)', part)
        if match:
            stem, start, end = match.groups()
            start, end = int(start), int(end)
            if start > end or end - start >= 512:
                raise ConversionError('NVUE 范围必须递增且不能超过 512 个成员')
            values = [stem + str(number) for number in range(start, end + 1)]
            prefix = stem
        else:
            values = [part]
            suffix = re.fullmatch(r'(.*?)[0-9]+', part)
            if suffix:
                prefix = suffix[1]
        if any(re.search(r'[0-9]-', item) for item in values):
            raise ConversionError('此 NVUE 复合范围暂不支持，请拆成单个成员或简单范围')
        for item in values:
            _scalar(item, schema)
        result.extend(values)
        if len(result) > 512:
            raise ConversionError('NVUE 范围不能超过 512 个成员')
    return list(dict.fromkeys(result))


def _parse(tokens, schema, index=0, path=(), member=False):
    properties = schema.get('properties', {})
    dynamic = schema.get('additionalProperties')
    is_object = schema.get('type') == 'object' or 'properties' in schema or dynamic is not None
    if index == len(tokens):
        # RA route-map permit is a presence node. Its optional exit-policy
        # child in 5.18 does not make the bare `action permit` incomplete.
        permit_action = (path[:3] == ('router', 'policy', 'route-map') and
                         path[-2:] == ('action', 'permit'))
        if is_object and (member or not properties and dynamic is None or permit_action):
            return [(path, {}, schema)]
        raise ConversionError('命令不完整，缺少参数值或子路径')
    if is_object:
        token = tokens[index]
        if token in properties:
            return _parse(tokens, properties[token], index + 1, path + (token,))
        if dynamic is not None and not token.startswith(('@', '-')):
            result = []
            for key in expand_members(token, schema.get('propertyNames', {'type': 'string'})):
                result.extend(_parse(tokens, dynamic, index + 1, path + (key,), member=True))
            if len(result) > 4096:
                raise ConversionError('单条命令展开的路径超过 4096 条')
            return result
        raise ConversionError('未知或不支持的 NVUE 路径：' + ' '.join(path))
    if len(tokens) - index != 1:
        raise ConversionError('参数值需为一个参数；含空格的文本请使用引号')
    return [(path, _scalar(tokens[index], schema), schema)]


@lru_cache(maxsize=128)
def command_assignments(commands, series='5.18'):
    from .custom_settings import command_lines
    normalized = command_lines(list(commands), 'common_nv_set')
    schema = configuration_schema(series)
    result = []
    for line, command in enumerate(normalized, 1):
        try:
            result.extend(_parse(shlex.split(command)[2:], schema))
        except ConversionError as error:
            raise ConversionError('公共 nv set 第 ' + str(line) + ' 行：' + str(error)) from None
    return tuple(result)


def _member_container(values, schema):
    """Expand existing range keys before overriding an individual member."""
    if 'additionalProperties' not in schema:
        return
    key_schema = schema.get('propertyNames', {'type': 'string'})
    for key in list(values):
        keys = expand_members(str(key), key_schema)
        if len(keys) == 1 and keys[0] == key:
            continue
        value = values.pop(key)
        for expanded in keys:
            if expanded in values:
                values[expanded] = _merge(copy.deepcopy(value), values[expanded])
            else:
                values[expanded] = copy.deepcopy(value)


def _merge(base, overlay):
    if isinstance(base, dict) and isinstance(overlay, dict):
        for key, value in overlay.items():
            base[key] = _merge(base.get(key), value)
        return base
    return copy.deepcopy(overlay)


def apply_commands(config, commands, series='5.18'):
    result = copy.deepcopy(config)
    root = configuration_schema(series)
    for path, value, _ in command_assignments(tuple(commands), series):
        target, schema = result, root
        for index, key in enumerate(path):
            _member_container(target, schema)
            # NVUE represents these single choices as object members.
            if len(path) >= 5 and path[0] == 'interface' and path[2:4] in (
                    ('link', 'state'), ('link', 'breakout')) and index == 4:
                for previous in list(target):
                    if previous != key:
                        target.pop(previous)
            child = schema.get('properties', {}).get(key, schema.get('additionalProperties', {}))
            if index == len(path) - 1:
                target[key] = _merge(target.get(key), value)
            else:
                if not isinstance(target.get(key), dict):
                    target[key] = {}
                target = target[key]
            schema = child
    return result
