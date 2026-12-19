"""Render the Project_ETH NVUE templates from effective Inventory values."""
import copy
from ipaddress import ip_interface
import json
from pathlib import Path
import re

from jinja2 import ChainableUndefined, FileSystemLoader, TemplateError
from jinja2.sandbox import SandboxedEnvironment
import yaml

from ..yaml2nvset import process_nvue_yaml
from .legacy import merge_yaml_mapping


def ipaddr(value, query=None):
    """Subset of the ansible.utils.ipaddr filter used by these templates."""
    try:
        address = ip_interface(str(value))
    except ValueError:
        return False
    if query is None:
        return str(value)
    return {'address': str(address.ip), 'version': address.version,
            'network/prefix': str(address.network)}[query]


def combine(base, override, recursive=False):
    result = copy.deepcopy(base)
    if recursive:
        merge_yaml_mapping(result, override)
    else:
        result.update(override)
    return result


def resolve_asn(value, asn):
    """The legacy workbooks reference the local ASN from group data."""
    if isinstance(value, dict):
        return {k: asn if k == 'asn' and isinstance(v, str) and re.fullmatch(r'\s*{{\s*bgp_asn\s*}}\s*', v)
                else resolve_asn(v, asn) for k, v in value.items()}
    if isinstance(value, list):
        return [resolve_asn(item, asn) for item in value]
    return value


def render_site(compilation, output):
    environment = SandboxedEnvironment(loader=FileSystemLoader(Path(__file__).with_name('templates')),
                                       undefined=ChainableUndefined, trim_blocks=True, lstrip_blocks=True,
                                       keep_trailing_newline=True)
    environment.filters.update({'ansible.utils.ipaddr': ipaddr, 'combine': combine,
                                'to_json': json.dumps, 'to_nice_yaml': yaml.safe_dump})
    template = environment.get_template('switch_nvue_yaml_conf_template.j2')
    (output / 'nvue').mkdir(parents=True)
    (output / 'nv-set').mkdir()
    for name, values in compilation.effective.items():
        try:
            # The included templates are static. Workbook strings are context data.
            context = resolve_asn(values, values.get('bgp_asn'))
            rendered = template.render({**context, 'inventory_hostname': name, 'groups': compilation.groups})
            document = yaml.safe_load(rendered)
            if not isinstance(document, list) or len(document) != 1 or not document[0].get('set'):
                raise ValueError('Expected one non-empty NVUE set document')
            commands = process_nvue_yaml(document)
            if not commands:
                raise ValueError('NVUE document produced no commands')
            (output / 'nvue' / (name + '.yaml')).write_text(rendered, encoding='utf-8')
            (output / 'nv-set' / (name + '.txt')).write_text('\n'.join(commands) + '\n', encoding='utf-8')
        except yaml.MarkedYAMLError as error:
            line = error.problem_mark.line + 1 if error.problem_mark else '?'
            compilation.report.error('RENDER_YAML', f'Invalid rendered NVUE at line {line}: {error.problem}.', name)
        except (TemplateError, ValueError, yaml.YAMLError, TypeError, AttributeError, KeyError) as error:
            compilation.report.error('RENDER', f'Unable to render the device ({type(error).__name__}).', name)
    compilation.report.require_ok()
    compilation.report.counts.update(nvue=len(compilation.effective), nv_set=len(compilation.effective))
