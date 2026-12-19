"""Wrap the shared NVUE YAML converter; flexible snippets use NVUE patch."""
import copy
import shlex

from .yaml2nvset import normalize_document, process_nvue_yaml
from .target import DEFAULT_CUMULUS_VERSION, normalize_cumulus_version


def render_commands(document, hostname, cumulus_version=DEFAULT_CUMULUS_VERSION, additions=None):
    """Accept parsed output YAML only; no separate device-model traversal."""
    cumulus_version = normalize_cumulus_version(cumulus_version)
    document = copy.deepcopy(normalize_document(document))
    if additions:
        from .nvset2yaml import apply_commands
        last = next(block for block in reversed(document) if 'set' in block)
        last['set'] = apply_commands(last['set'], additions, cumulus_version.rsplit('.', 1)[0])
    snippets = []
    for block in document:
        if 'set' not in block:
            continue
        config = block['set']
        system = config.get('system', {})
        system_config = system.get('config', {}) if isinstance(system, dict) else {}
        if not isinstance(system_config, dict) or 'snippet' not in system_config:
            continue
        snippet = system_config.pop('snippet')
        if not isinstance(snippet, dict):
            raise ValueError('NVUE snippet 必须为映射')
        if snippet:
            snippets.append({'set': {'system': {'config': {'snippet': snippet}}}})
        # Do not turn a snippet-only branch into a synthetic empty-path command.
        if not system_config:
            system.pop('config')
        if not system:
            config.pop('system')
    patch = snippets or None
    lines = ['#!/bin/sh', 'set -eu',
             '# ' + hostname + ' | Cumulus ' + cumulus_version + ' | offline candidate',
             '# Stages configuration only. Review the candidate before applying.',
             '# Use on a clean matching switch; existing unrelated settings are not removed.', '']
    for command in process_nvue_yaml(document):
        lines.append(shlex.join(shlex.split(command)))
    if patch:
        lines += ['', '# Flexible snippets are imported with the documented NVUE patch mechanism.',
                  'spx_snippet_dir=$(CDPATH= cd -- "$(dirname -- "$0")/../snippets" && pwd)',
                  'nv config patch "$spx_snippet_dir/' + hostname + '.yaml"']
    lines += ['', '# Review and apply manually after validation:',
              '# nv config diff', '# nv config apply', '']
    return '\n'.join(lines), patch
