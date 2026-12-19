"""Editable LLD inputs and read-only planning snapshots over the shared compiler."""
import copy
import csv
import io
import json
from pathlib import Path
import re
from zipfile import ZipFile, BadZipFile
import xml.etree.ElementTree as ET

from openpyxl import load_workbook
import yaml

from .inputs import ADDRESS_OPTION_KEYS, ADDRESS_POOL_KEYS, FABRIC_KEYS
from .target import SUPPORTED_TARGETS
from .excel_writer import write_workbook
from .lld import device_details
from .yaml_input import parse_yaml
from .naming import default_hostnames, host_device
from .management import management_details
from .network_modes import network_mode

MAX_XLSX = 20 * 1024 * 1024
EDITABLE = {'Fabric', 'Tenants', 'Parameters'}
LAYOUT_VERSION = 13
IMPORT_FILENAME = "LLD_Import.xlsx"
SWITCH_P2P = 'Switch P2P'
GPU_P2P = 'GPU P2P'
LEAF_SPINE_ID_COLUMN = 'Leaf ID / Spine ID'
CLUSTER_SWITCH_ID_COLUMN = 'Switch ID (Cluster-wide)'


def workbook_filename(layout_version=LAYOUT_VERSION):
    if type(layout_version) is not int or not 1 <= layout_version <= LAYOUT_VERSION:
        raise ValueError('不支持此 LLD 布局版本。')
    return 'LLD.xlsx' if layout_version == 1 else f'LLD-v{layout_version}.xlsx'


def _csv_records(result, filename):
    with (result / filename).open(encoding='utf-8-sig', newline='') as stream:
        yield from csv.DictReader(stream)


def device_sheet_names(layout_version):
    if layout_version >= 6:
        return ('Switches', 'GPU Nodes')
    return ('switches', 'GPU Nodes') if layout_version >= 5 else ('Devices', 'Host Devices')


def switch_override_fields(layout_version):
    if layout_version >= 8:
        return 'management_ip', 'management_gateway', 'loopback'
    return ('management_ip', 'management_gateway') if layout_version >= 4 else ()


def _devices(result, with_key=False, with_management=False, with_router_id=False):
    rows = []
    for row in _csv_records(result, 'inventory.csv'):
        device = json.loads((result / 'models' / (row['hostname'] + '.json')).read_text())
        details = device_details(device)
        rows.append([row['hostname'], row['role'], int(row['plane']), int(row['asn']),
                     row['loopback'], details['switch_id'], details['device_id'],
                     details['rail_id'], details['vtep_enabled']])
        if with_key:
            rows[-1].append(device.get('device_key', row['hostname']))
        if with_management:
            management = management_details(device['config'])
            rows[-1].extend([management['ip'], management['gateway']])
        if with_router_id:
            rows[-1].append(row['router_id'])
    return rows


HOST_HEADERS = ['hostname', 'su_id', 'rack_id', 'host_id', 'host_in_rack', 'device_key']


def _hosts(result, spec, headers):
    identities = sorted({(int(r['su_id']), int(r['host_id']))
                         for r in _csv_records(result, 'host-wiring.csv')})
    return [[record[k] for k in headers]
            for record in (host_device(spec, su, host) for su, host in identities)]


def _switch_p2p(result):
    return [[int(r['plane']), r['leaf'], r['leaf_port'], r['leaf_ip'],
             r['spine'], r['spine_port'], r['spine_ip'], 'default']
            for r in _csv_records(result, 'wiring.csv')]


def _gpu_p2p(host_links):
    return [[int(r['plane']), r['leaf'], r['leaf_port'], r['leaf_ip'],
             r['host'], r['host_interface_label'], r['host_ip'], r['tenant']]
            for r in host_links]


def _macs(result):
    if not (result / 'leaf-downlink-macs.csv').is_file():
        return []
    hosts = {(r['leaf'], r['leaf_port']): r for r in _csv_records(result, 'host-vf-macs.csv')}
    rows = []
    for r in _csv_records(result, 'leaf-downlink-macs.csv'):
        host = hosts.get((r['leaf'], r['leaf_port']), {})
        rows.append([int(r['plane']), int(r['su_id']), int(r['rail_id']), r['leaf'],
                     r['leaf_port'], r['mac'], host.get('host'),
                     int(host['host_id']) if host else None, host.get('vf_mac'), r['state']])
    return rows


def pin_target(config):
    """Apply documented legacy target defaults without rewriting stored revisions."""
    config=copy.deepcopy(config)
    spec=parse_yaml(yaml.safe_dump(config))
    config['fabric'].update(ra_version=spec.ra_version,platform=spec.platform,
                            model=spec.switch_model,cumulus_version=spec.cumulus_version)
    config['fabric'].update(spec.network_settings)
    for key in ADDRESS_OPTION_KEYS:
        config['fabric'].pop(key, None)
    config['fabric'].update(spec.pool_overrides)
    config['fabric'].pop('fabric_address_family', None)
    if spec.hosts_per_leaf is not None:
        config['fabric'].pop('hosts_per_su', None)
    return config


def _value(value):
    return json.dumps(value, ensure_ascii=False) if isinstance(value, (dict, list)) else value


def export_workbook(directory, job, layout_version=LAYOUT_VERSION, *, compact=False, include_inputs=False):
    """Build from a successful export; never execute or alter device configuration."""
    directory = Path(directory)
    filename = workbook_filename(layout_version)
    if compact:
        if layout_version != LAYOUT_VERSION:
            raise ValueError('回导版布局版本无效。')
        filename = IMPORT_FILENAME
    result = directory / 'result'
    config = pin_target(yaml.safe_load((directory / 'fabric-input.yaml').read_text()))
    report = json.loads((result / 'report.json').read_text())
    fabric = config['fabric']
    spec = parse_yaml(yaml.safe_dump(config))
    mode = network_mode(spec.network_mode)
    underlay = mode.underlay_family(spec)
    host = mode.host_family(spec)
    ipv6_underlay = underlay.name == 'ipv6'
    low, high = spec.hosts_per_leaf_range
    ecmp = report.get('underlay_ecmp')
    ecmp_summary = ' / '.join(', '.join(map(str, ecmp[role])) for role in ('leaf', 'spine')) if ecmp else '见对应设备配置'
    fabric_rows = [[k, _value(v)] for k, v in fabric.items()
                   if k != 'leaf_count' or 'leaves_per_rail' not in fabric]
    if layout_version >= 4:
        fabric_rows.extend([key, None] for key in ('management_subnet', 'management_gateway')
                           if key not in fabric)
    if layout_version >= 8:
        fabric_rows.extend([key, None] for key in ADDRESS_POOL_KEYS if key not in fabric)
    if layout_version >= 10 and 'loopback_plane_prefix' not in fabric:
        fabric_rows.append(['loopback_plane_prefix', None])
    parameters = []
    for key, value in config.get('defaults', {}).items():
        parameters.append(['defaults', '', key, _value(value)])
    for scope in ('roles', 'devices'):
        for target, values in config.get(scope, {}).items():
            parameters.extend([scope, target, key, _value(value)] for key, value in values.items())
    tenant_keys = ['name', 'vni', 'default', 'host_start', 'host_end']
    tenants = [[t.get(k) for k in tenant_keys] for t in config.get('tenants', [{'name': 'tenant01', 'vni': 4001, 'default': True}])] if spec.network_mode == 'l3evpn' else []
    total = job['summary']['total_devices']
    summary = [
        ['Cluster', job['cluster_name']], ['规划版本', job['cluster_revision']],
        ['部署目标', f"RA {fabric['ra_version']} / {fabric['platform']} / {fabric['model']} / Cumulus {fabric['cumulus_version']}"],
        ['规划模板', spec.target['template_name']],
        ['拓扑', 'Two-tier / ' + ('L3EVPN' if spec.network_mode == 'l3evpn' else 'Pure L3')],
        ['Underlay / Overlay 地址族', spec.underlay_address_family.upper() + ' / ' +
         (spec.overlay_address_family.upper() if spec.network_mode == 'l3evpn' else 'N/A')],
        ['Host–Leaf 地址族', spec.host_address_family.upper()],
        ['Underlay ECMP（Leaf / Spine）', ecmp_summary],
        ['Tenant ECMP', (', '.join(map(str, report['tenant_ecmp'])) if 'tenant_ecmp' in report else '见对应设备配置')
         if spec.network_mode == 'l3evpn' else 'N/A'],
        ['Telemetry 配置', report.get('telemetry', {}).get('summary', '见对应设备配置')],
        ['本地账号配置设备数', report.get('login', {}).get('configured_devices', 0)],
        ['公共 nv set 配置设备数', report.get('common_nv_set', {}).get('configured_devices', 0)],
        ['Plane / 每 Plane SU', f"{fabric['plane_count']} / {fabric['su_count']}"],
        ['每 Plane Leaf / Spine', f"{fabric.get('leaf_count',fabric['su_count']*fabric['rail_count']*fabric.get('leaves_per_rail',1))} / {fabric['spine_count']}"],
        ['每 SU Rail', fabric['rail_count']],
        ['集群交换机总数', total], ['本次输出设备数', report['exported_device_count']],
        ['物理 Host 总数', fabric['su_count']*spec.hosts_per_su],
        ['每 Leaf Host 数', low if low == high else f'{low}–{high}'],
        ['每 SU Host / 每 Rack Host', f"{spec.hosts_per_su} / {fabric.get('hosts_per_rack',128)}"],
        ['Host / Fabric Breakout', f"{report['host_breakout']}x {report['host_link_speed']} / {report['fabric_breakout']}x {report['link_speed']}"],
        ['Host–Leaf', f'{host.host_pool} · /{host.host_prefix_length}'],
        ['Leaf–Spine', f'{underlay.fabric_pool} · /{underlay.fabric_prefix_length}'],
        ['Loopback' if ipv6_underlay else 'Loopback / VTEP',
         f'{underlay.loopback_pool} · /{underlay.loopback_prefix_length} · 集群唯一'],
        ['Leaf ASN', '4200000000 + leaf-id'], ['Spine ASN', '4201000000'],
        ['Overlay Spine ID', ', '.join(map(str, report['overlay_spines'])) or 'N/A'],
        ['实施待确认', '主机 DOCA XPlane / PF-VF 对应 / 互联线缆长度 / 设备端验证'],
        ['完整接线与 MAC', 'P2P / MAC 工作表；原始 CSV 保留在配置 ZIP' if layout_version == 2 else
         '配置 ZIP：wiring.csv / host-wiring.csv / host-vf-macs.csv'],
    ]
    if report.get('loopback_overrides'):
        summary.append(['逐台 Loopback 覆盖', len(report['loopback_overrides'])])
    if underlay.loopback_subnets:
        summary.extend([f'Plane {plane} Loopback 子网', str(subnet)]
                       for plane, subnet in enumerate(underlay.loopback_subnets))
    if layout_version >= 4:
        summary.insert(summary.index(['Leaf ASN', '4200000000 + leaf-id']),
            ['管理网 / 网关', f'{spec.management_subnet} / {spec.management_gateway}'
             if spec.management_subnet else 'DHCP；可在 Fabric 设置公共网段，或在 Devices 逐台指定'])
    sheets = [
        dict(name='Summary', title='Spectrum-X · LLD Summary', note=('完整设计快照。大规模集群请使用 LLD_Import.xlsx 修改并回导。' if layout_version>=13 else
             '生成快照；修改黄色输入后上传 Web 重算。设备与接线明细仅覆盖本次输出范围。'), headers=['项目', '规划'], rows=summary, widths=[30,95]),
        dict(name='Fabric', title='Fabric · 部署与规模', note='黄色值可编辑；Leaf 总数由 SU × Rail × 每 Rail Leaf 数计算。', headers=['参数', '值'], rows=fabric_rows, widths=[40,70], editable=True),
        dict(name='Tenants', title='Tenant · 业务规划', note='Pure L3 使用 default VRF，此表留空。' if spec.network_mode == 'pure_l3' else '可编辑 / 添加行；Host 范围留空表示未指定，且必须保留一个默认 Tenant。', headers=tenant_keys, rows=tenants, widths=[30,18,18,18,18], editable=True),
        dict(name='Parameters', title='公共参数', note='可编辑 / 添加行。scope：defaults / roles / devices；列表值使用 JSON，如 ["10.0.0.1"]。', headers=['scope','target','parameter','value'], rows=parameters, widths=[20,32,30,65], editable=True),
    ]
    for name, source, title, keys, widths in [
        ('Devices','inventory.csv','设备 · IP 与 ASN', ['hostname','role','plane','asn','loopback'],[32,14,12,20,25]),
    ]:
        with (result / source).open(encoding='utf-8-sig', newline='') as stream:
            rows = [[int(r[k]) if k in ('plane','asn') and r[k] else r[k] for k in keys]
                    for r in csv.DictReader(stream)]
        sheets.append(dict(name=name, title=title, note='计算结果；本阶段不支持在明细表中直接修改地址、ASN 或接线。', headers=keys, rows=rows, widths=widths))
    if layout_version >= 2:
        sheets[-1].update(headers=['hostname','role','plane','asn','loopback','switch_id',
                                  'device_id','rail_id','vtep_enabled'],
                          rows=_devices(result, with_key=layout_version >= 3,
                                        with_management=layout_version >= 4, with_router_id=ipv6_underlay),
                          widths=[32,12,10,20,24,14,14,12,18],
                          note='switch_id：Loopback 全局编号；device_id：Leaf / Spine ID；Spine 的 Rail 留空。VTEP 状态取自实际 VXLAN 配置。')
    if layout_version >= 2 and not compact:
        switch_links = _switch_p2p(result)
        gpu_links = _gpu_p2p(_csv_records(result, 'host-wiring.csv'))
        if layout_version >= 9:
            switch_ip_width = 43 if ipv6_underlay else 24
            gpu_ip_width = 43 if host.name == 'ipv6' else 24
            sheets.extend([
                dict(name=SWITCH_P2P, title='Switch P2P · 交换机互联', note='并行链路逐条列出。',
                     headers=['plane','leaf','leaf_port','leaf_ip','spine','spine_port','spine_ip','vrf'],
                     rows=switch_links, widths=[10,32,16,switch_ip_width,32,20,switch_ip_width,20]),
                dict(name=GPU_P2P, title='GPU P2P · Leaf 到 GPU 下联', note='GPU 接口为逻辑标签。',
                     headers=['plane','leaf','leaf_port','leaf_ip','gpu_node','gpu_interface','gpu_ip','vrf'],
                     rows=gpu_links, widths=[10,32,16,gpu_ip_width,32,22,gpu_ip_width,20]),
            ])
        else:
            sheets.append(dict(name='P2P', title='P2P · 接口 IP 规划',
                note='覆盖本次输出涉及的 Leaf–Spine 和 Host–Leaf 链路，每行列出双方接口地址和前缀长度。Host 端口为逻辑标签。',
                headers=['plane','link_type','leaf','leaf_port','leaf_ip','peer','peer_port','peer_ip','vrf'],
                rows=[[plane, 'Leaf–Spine', *link] for plane, *link in switch_links]
                   + [[plane, 'Host–Leaf', *link] for plane, *link in gpu_links],
                widths=[10,16,32,16,24,32,20,24,20]))
        sheets.append(dict(name='MAC', title='MAC · Leaf 下联与 Host VF',
            note='包含预留下联端口；无 Host 的端口留空 Host/VF 字段。Host VF MAC 为主机侧配置规划。' if spec.mac.enabled else '此规划未启用静态 MAC。',
            headers=['plane','su_id','rail_id','leaf','leaf_port','leaf_mac','host','host_id','vf_mac','state'],
            rows=_macs(result), widths=[10,10,10,32,16,24,30,12,24,14]))
    if layout_version >= 3:
        devices = next(s for s in sheets if s['name'] == 'Devices')
        devices['headers'].append('device_key')
        devices['widths'].append(32)
        devices.update(editable_columns=['hostname'],
                       note='黄色 hostname 可编辑；device_key 为固定标识。IP、ASN、ID 和 VTEP 状态由规划计算。')
        devices['widths'][0] = max([32] + [len(r[0]) + 2 for r in devices['rows']])
        host_headers = HOST_HEADERS + ['global_rack_id'] if layout_version >= 12 else HOST_HEADERS
        hosts = _hosts(result, spec, host_headers)
        host_widths = [max([32] + [len(r[0]) + 2 for r in hosts]),10,12,12,16,32]
        host_note = '黄色 hostname 可编辑；同一物理主机跨 Plane / Rail 只列一次。rack_id 和 host_in_rack 为 SU 内机柜编号及柜内序号，均从 0 开始。'
        if layout_version >= 12:
            host_widths.append(20)
            host_note += ' global_rack_id 在整个 Cluster 内从 0 连续编号。'
        sheets.insert(sheets.index(devices) + 1, dict(name='Host Devices', title='Host Devices · 主机与机柜',
            note=host_note,
            headers=host_headers, rows=hosts, widths=host_widths,
            editable_columns=['hostname']))
    if layout_version >= 4:
        devices['headers'].extend(['management_ip', 'management_gateway'])
        devices['widths'].extend([26, 26])
        devices.update(editable_columns=['hostname', *switch_override_fields(layout_version)],
            note='黄色 hostname、management_ip（含掩码）和 management_gateway 可编辑。清空管理字段恢复公共分配；未改动的自动地址随 Fabric 重算。device_key 固定。')
    if layout_version >= 8:
        devices['note'] = ('黄色 hostname、loopback 和管理地址可编辑。Loopback 使用 IPv4 /32 或 IPv6 /128，'
                           '按 Underlay 地址族填写。清空地址字段恢复自动分配。device_key 固定。')
        devices['widths'][4] = 43 if ipv6_underlay else 25
    if layout_version >= 11:
        devices['headers'][5:7] = [CLUSTER_SWITCH_ID_COLUMN, LEAF_SPINE_ID_COLUMN]
        devices['widths'][5:7] = [25, 22]
    if layout_version >= 5:
        switch_sheet, host_sheet = device_sheet_names(layout_version)
        devices.update(name=switch_sheet, title='Switches · 交换机 IP 与 ASN')
        hosts = next(s for s in sheets if s['name'] == 'Host Devices')
        hosts.update(name=host_sheet, title='GPU Nodes · 主机与机柜')
        for row in summary:
            if row[0] == '管理网 / 网关' and not spec.management_subnet:
                row[1] = f'DHCP；可在 Fabric 设置公共网段，或在 {switch_sheet} 逐台指定'
    if ipv6_underlay and layout_version >= 2:
        switch_sheet = next(s for s in sheets if s['name'] == device_sheet_names(layout_version)[0])
        switch_sheet['headers'].append('router_id')
        switch_sheet['widths'].append(22)
    choices={key:list(dict.fromkeys(target[key] for target in SUPPORTED_TARGETS))
             for key in ('ra_version','platform','model','cumulus_version')}
    choices.update(plane_count=['2','4'],host_breakout=['2','4'],fabric_breakout=['2','4'])
    choices.update(network_mode=['l3evpn','pure_l3'], underlay_address_family=['ipv4','ipv6'],
                   overlay_address_family=['ipv4','ipv6'], host_address_family=['ipv4','ipv6'])
    choices['bgp_multipaths'] = ['64', '128', '256']
    choices['tenant_bgp_multipaths'] = ['64', '128', '256']
    choices['telemetry_enabled'] = ['true', 'false']
    choices['login_enabled'] = ['true', 'false']
    choices['common_nv_set_enabled'] = ['true', 'false']
    data = dict(sheets=sheets, choices=choices, table_borders=layout_version >= 7,
                metadata=[['schema',1],['job_id',job['id']],
                ['cluster_id',job['cluster_id']],['revision',job['cluster_revision']]])
    if layout_version >= 2:
        data['metadata'].append(['layout_version', layout_version])
    if compact or include_inputs:
        # Share model reads and editable rows when generating both workbooks.
        inputs = dict(data, sheets=[s for s in sheets if s['name'] in EDITABLE or s.get('editable_columns')],
                      metadata=data['metadata']+[['variant','inputs']])
        write_workbook(inputs, result / IMPORT_FILENAME)
        if compact:
            return result / IMPORT_FILENAME
    output = result / filename
    write_workbook(data, output)
    return output


def open_workbook(blob):
    if not blob or len(blob) > MAX_XLSX:
        raise ValueError('Excel 文件需为不超过 20 MiB 的 .xlsx。')
    try:
        with ZipFile(io.BytesIO(blob)) as archive:
            if sum(f.file_size for f in archive.infolist()) > 128 * 1024 * 1024 or len(archive.infolist()) > 2000:
                raise ValueError('Excel 解压后的内容过大。')
            for name in archive.namelist():
                if name.startswith('xl/worksheets/') and name.endswith('.xml'):
                    with archive.open(name) as stream:
                        for event,node in ET.iterparse(stream,events=('start','end')):
                            if event == 'end':
                                node.clear()
                                continue
                            if node.tag.endswith('}row') and int(node.attrib.get('r','1')) > 100000:
                                raise ValueError('Excel 表格范围过大。')
                            if node.tag.endswith('}c'):
                                address=re.fullmatch(r'([A-Z]+)([0-9]+)',node.attrib.get('r',''))
                                if address:
                                    letters,row=address.groups()
                                    column=0
                                    for character in letters:
                                        column=column*26+ord(character)-64
                                    if column>32 or int(row)>100000:
                                        raise ValueError('Excel 表格范围过大。')
        book = load_workbook(io.BytesIO(blob), read_only=True, data_only=False, keep_links=False)
        for sheet in book:
            if sheet.max_row is None or sheet.max_column is None:
                sheet.calculate_dimension(force=True)
            if sheet.max_row > 100000 or sheet.max_column > 32:
                book.close()
                raise ValueError('Excel 表格范围过大。')
        return book
    except (BadZipFile, KeyError, OSError, ET.ParseError) as error:
        raise ValueError('无法读取 Excel，请上传本系统导出的可回导 LLD。') from error


def metadata(book):
    if '_SPX' not in book.sheetnames:
        names = {name.casefold() for name in book.sheetnames}
        customer_sheets = {'summary', 'switches', 'gpu nodes', 'tenants', 'mac'}
        if names in (customer_sheets | {'p2p'},
                     customer_sheets | {SWITCH_P2P.casefold(), GPU_P2P.casefold()}):
            raise ValueError('客户版 LLD 不能回导，请使用设计版 Excel LLD。')
        raise ValueError('此工作簿不是可回导 LLD；请先从任务记录下载新版 Excel LLD。')
    return dict(book['_SPX'].iter_rows(min_row=1, max_col=2, values_only=True))


def _rows(sheet, inputs=False):
    for row in sheet.iter_rows(min_row=7):
        if all(c.value is None for c in row):
            continue
        if inputs:
            width={'Fabric':2,'Tenants':5,'Parameters':4}.get(sheet.title, sheet.max_column)
            if any(cell.value is not None for cell in row[width:]):
                raise ValueError(sheet.title + ' 存在不支持的额外输入列。')
            for cell in row:
                if cell.data_type in ('f','e'):
                    raise ValueError(f'{sheet.title}!{cell.coordinate}：输入不接受公式或 Excel 错误值。')
        yield [c.value for c in row]


def _parse(value):
    if isinstance(value,str):
        if value.lower() in ('true','false'):
            return value.lower() == 'true'
        if value.startswith(('[','{')):
            return json.loads(value)
    return value


def _read_names(sheet, original, candidate, kind, override_fields=(), defaults=None):
    headers = [c.value for c in original[6]]
    uploaded_headers = [c.value for c in sheet[6]]
    while uploaded_headers and uploaded_headers[-1] is None:
        uploaded_headers.pop()
    if uploaded_headers != headers:
        raise ValueError(sheet.title + ' 表头已改变，请保留原始字段名。')
    key_column, name_column = headers.index('device_key'), headers.index('hostname')
    editable = {name_column, *(headers.index(field) for field in override_fields)}
    previous = {row[key_column]: row for row in _rows(original)}
    seen = set()
    for row in _rows(sheet, True):
        while len(row) > len(headers) and row[-1] is None:
            row.pop()
        if len(row) != len(headers):
            raise ValueError(sheet.title + ' 请保留原有设备行及固定字段。')
        key = row[key_column]
        if not isinstance(key, str) or key not in previous or key in seen:
            raise ValueError(sheet.title + ' 的 device_key 未知或重复，请保留固定设备标识。')
        seen.add(key)
        before = previous[key]
        def fixed(values):
            return json.dumps([v for i, v in enumerate(values) if i not in editable], ensure_ascii=False)
        if fixed(row) != fixed(before):
            raise ValueError(sheet.title + ' 请保留原有设备行及固定字段。')
        name = row[name_column]
        if name != before[name_column]:
            aliases = candidate.setdefault('naming', {}).setdefault(kind, {})
            if name == (defaults or {}).get(key, key):
                aliases.pop(key, None)
            else:
                aliases[key] = name
    if seen != set(previous):
        raise ValueError(sheet.title + ' 请保留原有设备行及固定字段。')


def read_changes(book, original, config):
    if set(book.sheetnames) != set(original.sheetnames):
        raise ValueError('请保留 LLD 的工作表名称及结构。')
    candidate = copy.deepcopy(config)
    layout_version = metadata(original).get('layout_version', 1)
    switch_sheet, host_sheet = device_sheet_names(layout_version)
    override_fields = switch_override_fields(layout_version)
    name_sheets = {switch_sheet:'switches', host_sheet:'hosts'} if layout_version >= 3 else {}
    naming_defaults = default_hostnames(parse_yaml(yaml.safe_dump(config))) if name_sheets else {}
    for name in original.sheetnames:
        left, right = book[name], original[name]
        if name in name_sheets:
            _read_names(left, right, candidate, name_sheets[name],
                        override_fields=override_fields if name == switch_sheet else (),
                        defaults=naming_defaults[name_sheets[name]])
        elif name not in EDITABLE:
            # Allow sorting/filtering and formatting while preserving all derived records.
            def encode(rows):
                values=[]
                for row in rows:
                    row=list(row)
                    while row and row[-1] is None:
                        row.pop()
                    if row:
                        values.append(json.dumps(row,ensure_ascii=False,default=str))
                return sorted(values)
            start = 1 if name == '_SPX' else 6
            a=list(left.iter_rows(min_row=start, values_only=True))
            b=list(right.iter_rows(min_row=start, values_only=True))
            if encode(a) != encode(b):
                raise ValueError(name + ' 是计算结果，请在 Fabric / Tenants / Parameters 修改输入后重算。')
        elif tuple(c.value for c in left[6] if c.value is not None) != tuple(c.value for c in right[6] if c.value is not None):
            raise ValueError(name + ' 表头已改变，请保留原始字段名。')
    fabric, seen_fabric = {}, set()
    for row in _rows(book['Fabric'], True):
        key, value = row[:2]
        if key not in FABRIC_KEYS or key in seen_fabric:
            raise ValueError('Fabric 参数未知或重复：' + str(key))
        seen_fabric.add(key)
        if key in ADDRESS_OPTION_KEYS and (value is None or isinstance(value, str) and not value.strip()):
            continue
        if key in ('management_subnet', 'management_gateway') and value is None and key not in config['fabric']:
            continue
        fabric[key] = _parse(value)
        if isinstance(fabric[key],str) and fabric[key].isdecimal() and key not in ('ra_version','platform','model','cumulus_version'):
            fabric[key]=int(fabric[key])
    if 'leaf_count' in config['fabric'] and 'leaves_per_rail' in fabric:
        if 'leaf_count' in fabric:
            raise ValueError('leaf_count 为自动计算值，请修改 leaves_per_rail。')
        try:
            fabric['leaf_count'] = int(fabric['su_count']) * int(fabric['rail_count']) * int(fabric['leaves_per_rail'])
        except (ValueError, TypeError, KeyError) as error:
            raise ValueError('请填写有效的 SU、Rail 和每 Rail Leaf 数。') from error
    candidate['fabric'] = fabric
    tenant_keys=['name','vni','default','host_start','host_end']
    candidate['tenants'] = [{k:_parse(v) for k,v in zip(tenant_keys,row) if v is not None}
                            for row in _rows(book['Tenants'],True)]
    for tenant in candidate['tenants']:
        for key in ('vni','host_start','host_end'):
            if isinstance(tenant.get(key),str) and tenant[key].isdecimal():
                tenant[key]=int(tenant[key])
    if 'tenants' not in config and candidate['tenants'] == [dict(name='tenant01', vni=4001, default=True)]:
        candidate.pop('tenants')
    parameters={scope:{} for scope in ('defaults','roles','devices')}
    for row in _rows(book['Parameters'],True):
        scope,target,key,value=row[:4]
        if scope not in parameters or not isinstance(key,str):
            raise ValueError('Parameters 的 scope 或 parameter 无效。')
        if scope == 'defaults':
            if target is not None:
                raise ValueError('defaults 的 target 请留空。')
            values=parameters[scope]
        else:
            if not isinstance(target,str) or not target:
                raise ValueError('roles / devices 需要填写 target。')
            values=parameters[scope].setdefault(target,{})
        if key in values:
            raise ValueError('Parameters 参数重复：' + key)
        values[key]=_parse(value)
    for scope,values in parameters.items():
        if values or scope in config:
            candidate[scope]=values
    if override_fields:
        headers = [c.value for c in original[switch_sheet][6]]
        key_column = headers.index('device_key')
        previous = {row[key_column]: row for row in _rows(original[switch_sheet])}
        for row in _rows(book[switch_sheet], True):
            key = row[key_column]
            for field in override_fields:
                column = headers.index(field)
                if row[column] != previous[key][column]:
                    values = candidate.setdefault('devices', {}).setdefault(key, {})
                    if values.get(field) != config.get('devices', {}).get(key, {}).get(field):
                        raise ValueError(f'{field} 在 {switch_sheet} 和 Parameters 同时修改，请只在一处设置。')
                    if row[column] is None:
                        values.pop(field, None)
                    else:
                        values[field] = row[column]
                    if not values and key not in config.get('devices', {}):
                        candidate['devices'].pop(key)
        if not candidate.get('devices') and 'devices' not in config:
            candidate.pop('devices', None)
    if 'naming' in candidate:
        for kind in list(candidate['naming']):
            if not candidate['naming'][kind] and kind not in config.get('naming', {}):
                candidate['naming'].pop(kind)
        if not candidate['naming'] and 'naming' not in config:
            candidate.pop('naming')
    return candidate


def differences(before, after, path=''):
    if before is None and isinstance(after,dict):
        before={}
    elif after is None and isinstance(before,dict):
        after={}
    if isinstance(before,dict) and isinstance(after,dict):
        return [change for key in sorted(set(before)|set(after)) for change in
                differences(before.get(key),after.get(key),path+'.'+key if path else key)]
    return [] if before == after else [dict(path=path,before=before,after=after)]
