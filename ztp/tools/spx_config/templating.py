"""Compose feature templates into a single NVUE configuration mapping."""
from collections.abc import Mapping

import yaml
from jinja2 import Environment, PackageLoader, StrictUndefined


def merge_config(base, fragment, path=()):
    """Combine disjoint feature paths; reject two templates owning one value.

    Copy only mappings on the merged path. Neither the device model nor an
    earlier feature fragment is mutated by rendering.
    """
    result = dict(base)
    for key, value in fragment.items():
        if key not in result:
            result[key] = value
        elif isinstance(result[key], Mapping) and isinstance(value, Mapping):
            result[key] = merge_config(result[key], value, path + (str(key),))
        else:
            raise ValueError('模板重复定义配置路径：' + '.'.join(path + (str(key),)))
    return result


def only_keys(mapping, keys):
    return {key: value for key, value in mapping.items() if key in keys}


def without_keys(mapping, keys):
    return {key: value for key, value in mapping.items() if key not in keys}


def neighbors_for(mapping, group, exclude=False):
    return {key: value for key, value in mapping.items()
            if (value.get('peer-group') == group) != exclude}


def order_like(value, reference):
    """Retain model ordering so a template refactor does not reorder commands."""
    if isinstance(value, Mapping) and isinstance(reference, Mapping):
        keys = [key for key in reference if key in value]
        keys.extend(key for key in value if key not in reference)
        return {key: order_like(value[key], reference.get(key)) for key in keys}
    return value


def template_environment():
    env = Environment(loader=PackageLoader('spx_config', 'templates'),
                      undefined=StrictUndefined, keep_trailing_newline=True,
                      trim_blocks=True, lstrip_blocks=True)
    env.filters.update(
        to_yaml=lambda value: yaml.safe_dump(
            value, sort_keys=False, allow_unicode=True, width=120).rstrip(),
        merge_config=merge_config, only_keys=only_keys, without_keys=without_keys,
        neighbors_for=neighbors_for, order_like=order_like)
    return env
