import argparse
import json
import os
import sys

from .addressing import host_leaf, leaf_spine, loopback
from .models import ClusterSize, FabricSpec
from .reference import prepare
from .inputs import GenerationSpec, default_ipv4_loopback_pool
from .generator import generate
from .yaml_input import read_input
from .target import DEFAULT_RA_VERSION, SUPPORTED_CUMULUS_VERSIONS, default_cumulus_version


def main():
    parser = argparse.ArgumentParser(description='SPX Cumulus fabric preparation')
    sub = parser.add_subparsers(dest='command', required=True)
    web = sub.add_parser('web', help='启动本地 Web 参数输入、规划预览与配置生成服务')
    web.add_argument('--port', type=int, default=int(os.environ.get('SPX_PORT', '8765')))
    web.add_argument('--host', default=os.environ.get('SPX_HOST', '127.0.0.1'))
    web.add_argument('--allowed-host', action='append', help='额外允许的 HTTP Host，可重复')
    web.add_argument('--data-dir', default=os.environ.get('SPX_DATA_DIR', '.spx-web'), help='独立的 Web 任务与输出目录')
    web.add_argument('--baseline-dir', default=os.environ.get('SPX_BASELINE_DIR'), help='可选历史基线文件目录')
    baseline = sub.add_parser('prepare', help='拆分并还原采集样例，不推算新地址')
    baseline.add_argument('--reference', required=True)
    baseline.add_argument('--output', required=True)
    gen = sub.add_parser('generate', help='从 YAML、Excel 或规模参数生成 two-tier 配置与 LLD')
    gen.add_argument('--input', help='YAML 配置文件，兼容 Fabric/Tenants Excel 工作簿')
    gen.add_argument('--output', required=True)
    gen.add_argument('--workers', default=os.environ.get('SPX_GENERATION_WORKERS', 'auto'),
                     help='设备配置生成进程数：auto（按 CPU 自动选择，最多 8）或 1–32；1 为串行')
    gen.add_argument('--plane', type=int, action='append', help='只建模指定 Plane，可重复；不改变整体规划')
    gen.add_argument('--device', action='append', help='只输出指定设备的完整配置，可重复')
    gen.add_argument('--topology', choices=['two-tier', 'three-tier'])
    gen.add_argument('--ra-version', choices=['2.3.2', '2.4'], help='RA version; defaults to 2.3.2')
    gen.add_argument('--platform', help='GPU platform; currently GB300')
    gen.add_argument('--model', help='Switch model; currently SN5610')
    gen.add_argument('--cumulus-version', choices=['5.18', '5.19', *SUPPORTED_CUMULUS_VERSIONS],
                     help='目标 Cumulus 版本；省略时使用该 RA 的默认版本')
    gen.add_argument('--plane-count', type=int, choices=[2, 4])
    gen.add_argument('--su-count', type=int)
    gen.add_argument('--spine-count', type=int)
    gen.add_argument('--rail-count', type=int)
    gen.add_argument('--leaf-count', type=int)
    gen.add_argument('--leaves-per-rail', type=int)
    gen.add_argument('--hosts-per-su', type=int)
    gen.add_argument('--hosts-per-leaf', type=int, help='每台 Leaf 的 Host 数；每 SU Host 数按每 Rail Leaf 数自动推导')
    gen.add_argument('--breakout', type=int, choices=[2, 4])
    gen.add_argument('--host-breakout', type=int, choices=[2, 4])
    gen.add_argument('--fabric-breakout', type=int, choices=[2, 4])
    gen.add_argument('--spine-downlink-ports', type=int)
    gen.add_argument('--underlay-address-family', '--fabric-address-family', dest='fabric_address_family',
                     choices=['ipv4', 'ipv6'], help='Underlay 地址族；ipv6 用于 Pure L3 IPv6')
    gen.add_argument('--overlay-address-family', choices=['ipv4', 'ipv6'],
                     help='Overlay 地址族；当前仅实现 ipv4')
    gen.add_argument('--host-address-family', choices=['ipv4', 'ipv6'],
                     help='Host–Leaf 地址族；Pure L3 要求与 Underlay 地址族一致')
    gen.add_argument('--network-mode', choices=['l3evpn', 'pure_l3'],
                     help='网络模式：l3evpn（默认）或 pure_l3')
    gen.add_argument('--links-per-pair', type=int)
    gen.add_argument('--overlay-spines')
    gen.add_argument('--hosts-per-rack', type=int)
    gen.add_argument('--leaf-id-start', type=int)
    gen.add_argument('--spine-id-start', type=int)
    gen.add_argument('--su-id-start', type=int)
    gen.add_argument('--loopback-offset', type=int)
    gen.add_argument('--loopback-plane-prefix', type=int, help='每 Plane 独立 IPv4 Loopback 子网的前缀长度')
    address = sub.add_parser('address', help='按显式编号计算 two-tier 地址，Plane 之间复用')
    kinds = address.add_subparsers(dest='kind', required=True)
    host = kinds.add_parser('host-leaf')
    host.add_argument('--rail-id', type=int, required=True)
    host.add_argument('--su-id', type=int, required=True)
    host.add_argument('--host-id', type=int, required=True)
    host.add_argument('--prefix', default='172.16.0.0/16')
    link = kinds.add_parser('leaf-spine')
    link.add_argument('--spine-id', type=int, required=True)
    link.add_argument('--link-index', type=int, required=True)
    link.add_argument('--link-capacity', type=int, default=256)
    link.add_argument('--prefix', default='10.254.0.0/16')
    lo = kinds.add_parser('loopback')
    lo.add_argument('--switch-id', type=int, required=True)
    plan = sub.add_parser('plan', help='输出 two-tier 设备 ID 与 Loopback 规划，不生成完整配置')
    plan.add_argument('--topology', choices=['two-tier', 'three-tier'], default='two-tier')
    plan.add_argument('--plane-count', type=int, choices=[2, 4], required=True)
    plan.add_argument('--su-count', type=int, required=True)
    plan.add_argument('--spine-count', type=int, required=True)
    plan.add_argument('--rail-count', type=int, default=4, help='每 SU 的 Rail 数，默认 4')
    plan.add_argument('--leaf-count', type=int, help='每 Plane 的 Leaf 总数；默认每 Rail 一台')
    size = sub.add_parser('size', help='读取集群规模，支持同一 Rail 多台 Leaf')
    size.add_argument('--topology', choices=['two-tier', 'three-tier'], default='two-tier')
    size.add_argument('--plane-count', type=int, choices=[2, 4], required=True)
    size.add_argument('--su-count', type=int, required=True, help='每 Plane 的 SU 数')
    size.add_argument('--spine-count', type=int, required=True, help='每 Plane 的 Spine 数')
    size.add_argument('--leaf-count', type=int, required=True, help='每 Plane 的 Leaf 总数')
    size.add_argument('--rail-count', type=int, required=True, help='每 SU 的 Rail 数')
    for command in (plan, size):
        command.add_argument('--leaf-id-start', type=int, default=0)
        command.add_argument('--spine-id-start', type=int, default=0)
        command.add_argument('--su-id-start', type=int, default=0)
        command.add_argument('--loopback-offset', type=int, default=0)
    args = parser.parse_args()
    try:
        if args.command == 'web':
            from .web_server import serve
            allowed = args.allowed_host or [h.strip() for h in os.environ.get('SPX_ALLOWED_HOSTS', '').split(',') if h.strip()]
            serve(args.port, args.data_dir, host=args.host, allowed_hosts=allowed,
                  baseline_dir=args.baseline_dir)
        elif args.command == 'generate':
            keys = ['topology', 'ra_version', 'platform', 'model', 'cumulus_version', 'plane_count', 'su_count', 'spine_count', 'rail_count',
                    'leaf_count', 'leaves_per_rail', 'hosts_per_su', 'hosts_per_leaf', 'breakout',
                    'links_per_pair', 'overlay_spines', 'hosts_per_rack',
                    'leaf_id_start', 'spine_id_start', 'su_id_start', 'loopback_offset', 'loopback_plane_prefix',
                    'host_breakout', 'fabric_breakout', 'spine_downlink_ports',
                    'fabric_address_family', 'overlay_address_family', 'host_address_family', 'network_mode']
            if args.input:
                if any(getattr(args, key) is not None for key in keys):
                    raise ValueError('--input 不与规模选项混用；请在输入文件中修改参数')
                spec = read_input(args.input)
            else:
                for key in ['plane_count', 'su_count', 'spine_count', 'rail_count']:
                    if getattr(args, key) is None:
                        raise ValueError('缺少 --' + key.replace('_', '-'))
                if args.hosts_per_su is None and args.hosts_per_leaf is None:
                    raise ValueError('需填写 --hosts-per-su 或 --hosts-per-leaf')
                leaves = args.leaf_count
                if args.leaves_per_rail is not None:
                    derived = args.su_count * args.rail_count * args.leaves_per_rail
                    if leaves is not None and leaves != derived:
                        raise ValueError('--leaf-count 与 --leaves-per-rail 数量冲突')
                    leaves = derived
                if leaves is None:
                    raise ValueError('需填写 --leaf-count 或 --leaves-per-rail')
                ra_version = args.ra_version or DEFAULT_RA_VERSION
                size = ClusterSize(FabricSpec(args.topology or 'two-tier', args.plane_count),
                                   args.su_count, args.spine_count, leaves, args.rail_count,
                                   0 if args.leaf_id_start is None else args.leaf_id_start,
                                   0 if args.spine_id_start is None else args.spine_id_start,
                                   0 if args.su_id_start is None else args.su_id_start,
                                   0 if args.loopback_offset is None else args.loopback_offset,
                                   loopback_ipv4_pool=default_ipv4_loopback_pool(ra_version))
                overlay = None if args.overlay_spines in (None, 'auto') else tuple(
                    int(x.strip()) for x in args.overlay_spines.split(','))
                spec = GenerationSpec(size, args.hosts_per_su, args.breakout,
                                      args.links_per_pair, overlay,
                                      hosts_per_rack=128 if args.hosts_per_rack is None else args.hosts_per_rack,
                                      host_breakout=args.host_breakout, fabric_breakout=args.fabric_breakout,
                                      spine_downlink_ports=args.spine_downlink_ports,
                                      fabric_address_family=args.fabric_address_family or 'ipv4',
                                      overlay_address_family=args.overlay_address_family or 'ipv4',
                                      host_address_family=args.host_address_family or 'ipv4',
                                      network_mode=args.network_mode or 'l3evpn',
                                      cumulus_version=args.cumulus_version or default_cumulus_version(ra_version),
                                      ra_version=ra_version,
                                      platform=args.platform or 'GB300',
                                      switch_model=args.model or 'SN5610',
                                      hosts_per_leaf=args.hosts_per_leaf,
                                      loopback_plane_prefix=args.loopback_plane_prefix)
            print(json.dumps(generate(spec, args.output, args.plane, args.device,
                                      workers=args.workers), indent=2, ensure_ascii=False))
        elif args.command == 'size':
            result = ClusterSize(FabricSpec(args.topology, args.plane_count),
                                 args.su_count, args.spine_count,
                                 args.leaf_count, args.rail_count,
                                 args.leaf_id_start, args.spine_id_start,
                                 args.su_id_start, args.loopback_offset).summary()
            print(json.dumps(result, indent=2, ensure_ascii=False))
        elif args.command == 'plan':
            leaf_count = args.leaf_count
            if leaf_count is None:
                leaf_count = args.su_count * args.rail_count
            result = ClusterSize(FabricSpec(args.topology, args.plane_count),
                                 args.su_count, args.spine_count,
                                 leaf_count, args.rail_count,
                                 args.leaf_id_start, args.spine_id_start,
                                 args.su_id_start, args.loopback_offset).to_plan().device_plan()
            print(json.dumps(result, indent=2, ensure_ascii=False))
        elif args.command == 'address':
            if args.kind == 'host-leaf':
                result = host_leaf(args.rail_id, args.su_id, args.host_id, args.prefix).to_dict()
            elif args.kind == 'leaf-spine':
                result = leaf_spine(args.spine_id, args.link_index, args.prefix,
                                    args.link_capacity).to_dict()
            else:
                result = {'loopback': loopback(args.switch_id)}
            print(json.dumps(result, indent=2, ensure_ascii=False))
        else:
            print(json.dumps(prepare(args.reference, args.output), indent=2, ensure_ascii=False))
    except (ValueError, OSError) as error:
        print(str(error), file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
