"""Port-speed-dependent telemetry settings shared by Leaf and Spine."""
from functools import lru_cache
import copy
from importlib.resources import files
import json


@lru_cache(maxsize=2)
def _settings(series):
    return json.loads(files('spx_config').joinpath(
        'profiles', 'telemetry-' + series + '.json').read_text())


def counter_histogram(speed, series):
    profiles = _settings(series)['counter_histograms']
    if speed not in profiles:
        raise ValueError('缺少 ' + speed + ' 的 Counter histogram 标准参数')
    return {'counter-type': {direction: dict(profiles[speed])
                             for direction in ('rx-byte', 'tx-byte')}}


def apply_telemetry(config, enabled, series):
    """Include the RA telemetry baseline, or omit all NVUE telemetry branches."""
    if not enabled:
        config['system'].pop('telemetry', None)
        for interface in config['interface'].values():
            interface.pop('telemetry', None)
        return
    config['system']['telemetry']['snapshot'] = copy.deepcopy(_settings(series)['packet_snapshot'])


def apply_step_time_estimation(config, host_ports):
    if not host_ports or 'telemetry' not in config['system']:
        return
    config['system']['telemetry']['step-time-estimation'] = {
        'batch-interval': 90, 'export': {'state': 'enabled'}}
    for port in host_ports:
        config['interface'][port]['telemetry']['step-time-estimation'] = {'state': 'enabled'}


def telemetry_summary(devices):
    included = sum(d['public_parameters']['telemetry_enabled'] for d in devices)
    omitted = len(devices) - included
    summary = '包含' if not omitted else '不包含' if not included else f'按设备（包含 {included} / 不包含 {omitted}）'
    return {'state': 'included' if not omitted else 'omitted' if not included else 'mixed',
            'included_devices': included, 'omitted_devices': omitted, 'summary': summary}
