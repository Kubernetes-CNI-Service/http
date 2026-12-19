"""NVUE YAML-to-command conversion adapted from the user's Ansible project.

Source: cumulus-multisite-inventory/ansible/scripts/yaml2nvset.py.
Retains recursive conversion, bool on/off, list/null handling and breakout
range compaction. Keys are shell-quoted as well as values, and unsupported
document operations are rejected rather than silently omitted.
"""
from collections import Counter, defaultdict
import re
import shlex


def format_scalar(value):
    if isinstance(value, bool):
        return 'on' if value else 'off'
    if isinstance(value, (str, int, float)):
        return shlex.quote(str(value))
    raise ValueError('NVUE CLI 不支持的值：' + repr(value))


def yaml_to_nv_commands(data, prefix=''):
    """Walk NVUE paths; empty mappings add a member, nulls are omitted."""
    if isinstance(data, dict):
        for key, value in data.items():
            if not isinstance(key, (str, int)) or isinstance(key, bool):
                raise ValueError('NVUE 路径键必须为字符串或整数')
            key = shlex.quote(str(key))
            new_prefix = f'{prefix} {key}' if prefix else key
            if value is None:
                continue
            if isinstance(value, dict) and not value:
                yield f'nv set {new_prefix}'
            else:
                yield from yaml_to_nv_commands(value, new_prefix)
    elif isinstance(data, list):
        for item in data:
            yield from yaml_to_nv_commands(item, prefix)
    elif data is not None and prefix:
        yield f'nv set {prefix} {format_scalar(data)}'


def compact_breakout_commands(commands):
    """Borrowed range compaction: preserve gaps, modes, lanes and reassignments."""
    pattern = re.compile(r'^nv set interface swp([1-9][0-9]*) link breakout (.+)$')
    matches = [(index, int(match[1]), match[2])
               for index, command in enumerate(commands)
               if (match := pattern.fullmatch(command))]
    counts = Counter(port for _, port, _ in matches)
    groups = defaultdict(list)
    for index, port, settings in matches:
        if counts[port] == 1:
            groups[settings].append((port, index))
    replacements, removed = {}, set()

    def emit(run, settings):
        if len(run) < 2:
            return
        indexes = [index for _, index in run]
        first = min(indexes)
        replacements[first] = f'nv set interface swp{run[0][0]}-{run[-1][0]} link breakout {settings}'
        removed.update(indexes)

    for settings, entries in groups.items():
        run = []
        for entry in sorted(entries):
            if run and entry[0] != run[-1][0] + 1:
                emit(run, settings)
                run = []
            run.append(entry)
        emit(run, settings)
    return [replacements.get(index, command) for index, command in enumerate(commands)
            if index not in removed or index in replacements]


def normalize_document(document):
    if isinstance(document, dict):
        document = [document]
    if not isinstance(document, list) or not document:
        raise ValueError('NVUE 文档必须包含非空 set 块')
    has_set = False
    for block in document:
        if not isinstance(block, dict) or len(block) != 1:
            raise ValueError('NVUE 每个块必须只有 set 或 header')
        operation = next(iter(block))
        if operation not in ('set', 'header') or not isinstance(block[operation], dict):
            raise ValueError('只支持 NVUE set/header 块，不能忽略 unset 或其他操作')
        if operation == 'set':
            has_set = True
    if not has_set:
        raise ValueError('NVUE 文档缺少 set 块')
    return document


def process_nvue_yaml(document):
    commands = []
    for block in normalize_document(document):
        if 'set' in block:
            # Preserve assignment order between set blocks, as in the source.
            commands.extend(compact_breakout_commands(list(yaml_to_nv_commands(block['set']))))
    return commands
