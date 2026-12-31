#!/usr/bin/env python3
"""Python 3.9+ 管理服务器运行，默认仅向交换机执行只读 nv 命令（请先 --dry-run 核对设备与命令计划）。
默认从当前目录的 02-devices_config.csv 或 device_config.csv 取交换机，缺省时读取活动项目清单。
  python3 tools/helper-nv-verify.py --jobs 8 --rounds 2
  python3 tools/helper-nv-verify.py --csv 02-devices_config.csv --mode candidate
--probe-batch 默认仅附加纯 NV 批量探针（nv show ...）；仅在显式同时指定 --allow-non-nv-probes 时
才会附加 ip / ethtool / perfquery 等只读非 NV 诊断命令，且探针指标与基准计时隔离记录。
指定旧 --targets-from FILE 或 --cumulus/--ib/--nvlink 时仍用原双格式核对路径。
CSV 使用 --mode verify --all 可做相同全量核对，会产生大量文件。
采集含敏感配置。--skip-config 为非全量。--replay DIR 可离线分析双格式核对包。
"""
from __future__ import annotations
import argparse
import ipaddress
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from collections import Counter
import zipfile
import statistics
import copy
import csv
import hashlib
import inspect
import io
import itertools
import json
import os
import re
import shlex
import subprocess
import sys
import tarfile
import tempfile
import time
from collections import defaultdict
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from pathlib import Path

# 可直接填写 user@IP 或 ~/.ssh/config 中的别名。命令行参数优先。切勿填密码。
PROBE_BATCH_CMDS = {
    "cumulus": [
        ("probe_nvue_root_interface", "nv show interface -o json", "json"),
        ("probe_nvue_qos_roce", "nv show qos roce -o json", "json"),
    ],
    "ib": [
        ("probe_nvue_root_interface", "nv show interface -o json", "json"),
        ("probe_nvue_link_diagnostics", "nv show interface link-diagnostics -o json", "json"),
    ],
    "nvlink": [
        ("probe_nvue_root_interface", "nv show interface -o json", "json"),
        ("probe_nvue_link_diagnostics", "nv show interface link-diagnostics -o json", "json"),
    ],
}

NON_NV_PROBE_BATCH_CMDS = {
    "cumulus": [
        ("probe_kernel_ip_link_stats", "/sbin/ip -j -s -d link show", "json"),
        (
            "probe_asic_ethtool_swp",
            'rc_eth=0; for p in /sys/class/net/swp*; do [ -e "$p" ] || continue; n=${p##*/}; echo "=== $n ==="; /sbin/ethtool -S "$n" || rc_eth=$?; done; exit $rc_eth',
            "text",
        ),
    ],
    "ib": [
        ("probe_kernel_ip_link_stats", "/sbin/ip -j -s -d link show", "json"),
        ("probe_ib_perfquery_ext", "/usr/sbin/perfquery -x", "text"),
    ],
    "nvlink": [
        ("probe_kernel_ip_link_stats", "/sbin/ip -j -s -d link show", "json"),
    ],
}


def candidate_probe_plan(kind, args):
    if kind not in TARGETS:
        raise ValueError(f"不支持的平台类型: {kind}")
    if not getattr(args, "probe_batch", False):
        return []
    plan = list(PROBE_BATCH_CMDS[kind])
    if getattr(args, "allow_non_nv_probes", False):
        plan.extend(NON_NV_PROBE_BATCH_CMDS[kind])
    return plan

TARGETS = {"cumulus": "", "ib": "", "nvlink": ""}
BASE = "nv show interface"
VIEWS = {"cumulus": ["ber", "carrier-stats", "counters", "lldp-detail", "detail"],
         "ib": ["detail", "link-diagnostics"], "nvlink": ["detail", "link-diagnostics"]}
# 优先保留原脚本的 CLI 拼写，单数 counter 是现场使用的缩写。
SUFFIX = {"cumulus": ["link phy health", "", "counter"], "ib": ["link phy health", "counter"],
          "nvlink": ["link phy-detail", "link counters"]}
INFO = ["platform inventory", "platform firmware", "platform environment temperature",
        "platform transceiver detail", "system image", "system health"]
EXTRA = {"cumulus": ["evpn multihoming esi", "vrf default router bgp neighbor"],
         "ib": ["ib device"], "nvlink": ["ib device", "platform environment leakage", "cluster apps running"]}
PREFIX = {"cumulus": "SPX", "ib": "IBL", "nvlink": "NVL"}
FIELDS = {k: ("Effective-BER,Effective-Error," + v).split(",") for k,v in {
    "cumulus": "Carrier-Transitions,Date,Time,ECN-Marked,PFC-Receive,PFC-Send,Oper-Status,Peer,Peer-Interface",
    "ib": "Carrier-Down-Count,QP1-Drops-Receive,QP1-Drops-Transmit,State",
    "nvlink": "Link-Downed,QP1-Drops,State"}.items()}
RX = {"cumulus": r"swp[\w.-]*s[0-7][\w.-]*", "ib": r"sw[0-9]+p[1-4]", "nvlink": r"acp[0-9]+"}
OPTIONAL = {"Peer","Peer-Interface"}
NAMES = {"cumulus": "swp1s0", "ib": "sw1p1", "nvlink": "acp1"}
RANGE = {"cumulus": "swp1s0-1", "ib": "sw1p1-2", "nvlink": "acp1-2"}
CANON = dict(zip(["Effective-BER","Effective-Error","Carrier-Transitions","Date","Time",
    "ECN-Marked","PFC-Receive","PFC-Send","Oper-Status","Peer","Peer-Interface",
    "Carrier-Down-Count","QP1-Drops-Receive","QP1-Drops-Transmit","State","Link-Downed","QP1-Drops"],
    ["effective_ber","effective_errors","carrier_transitions","last_change_date","last_change_time",
     "ecn_marked_packets_tx","pause_frames_rx","pause_frames_tx","oper_state","peer_name","peer_port",
     "carrier_down_count","qp1_drops_rx","qp1_drops_tx","oper_state","link_downed","qp1_drops"]))
ORDER = ["id","role","scope","format","command","utc","wall_ms","rc","status",
         "bytes","err_bytes","sha256","stderr_sha256","stdout","stderr"]


def digest(data):
    return hashlib.sha256(data).hexdigest()


def dump(path, obj):
    path.write_text(json.dumps(obj, ensure_ascii=False, indent=2, default=str)+"\n",encoding="utf-8")


def write_csv(path, cols, lines):
    with path.open("w",encoding="utf-8",newline="") as f:
        out=csv.writer(f,lineterminator="\n")
        out.writerow(cols)
        out.writerows(lines)


def read_csv(path):
    with path.open(encoding="utf-8",newline="") as f:
        return list(csv.DictReader(f))


def nat(s):
    return tuple((0,int(x)) if x.isdigit() else (1,x) for x in re.split(r"(\d+)",s))


def clean(s):
    return re.sub(r"\x1b\[[0-9;]*[a-zA-Z]","",str(s)).strip()


def data_json(data):
    def unique(pairs):
        obj={}
        for k,v in pairs:
            if k in obj:
                raise ValueError("duplicate key")
            obj[k]=v
        return obj
    return json.loads(data,parse_float=Decimal,object_pairs_hook=unique)


def ports_text(text, kind):
    lines=clean(text).splitlines()
    headers={}
    result={}
    for i,line in enumerate(lines):
        if line.strip().startswith("Interface") and i+1<len(lines):
            runs=list(re.finditer(r"-+",lines[i+1]))
            if len(runs)>=2:
                starts=[x.start() for x in runs]+[None]
                headers={line[a:b].strip().lower():(a,b) for a,b in zip(starts,starts[1:])}
            continue
        parts=line.split()
        if len(parts)<2:
            continue
        def get(h):
            if h not in headers:
                return ""
            a,b=headers[h]
            return clean(line[a:b])
        name=parts[0]
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}",name):
            continue
        if kind=="cumulus" and name.startswith("swp"):
            pass  # Cumulus preserves legacy matching on the four extracted columns below.
        elif not re.fullmatch(RX[kind],name) and not (
            kind=="nvlink" and (get("type").lower()=="nvl" or (len(parts)>4 and parts[4].lower()=="nvl"))):
            continue
        if kind=="cumulus":
            oper=get("oper status") or (parts[2] if len(parts)>2 else "")
            peer=get("remote host") if "remote host" in headers else (parts[6] if len(parts)>=7 else "")
            remote=get("remote port") if "remote port" in headers else (parts[7] if len(parts)>=8 else "")
            if re.search(r"^swp.*s[0-7]","\t".join((name,oper,peer,remote))):
                result[name]={"Oper-Status":oper,"Peer":peer,"Peer-Interface":remote}
        else:
            result[name]={"State":get("state") or get("oper status") or parts[1]}
    return result


def pick_ports(ports,limit):
    names=sorted(ports,key=nat)
    if limit==0 or limit>=len(names):
        return names
    selected=[]
    for state in ("up","down"):
        for n in names:
            if ports[n].get("State",ports[n].get("Oper-Status","")).lower()==state:
                selected.append(n)
                break
    return list(dict.fromkeys(selected+names[-1:]+names))[:limit]


def range_pair(ports):
    # 仅对同一固定前缀、末段数字相邻的两个真实端口探测范围语法。
    for n in sorted(ports,key=nat):
        m=re.fullmatch(r"(.+?\D)(\d+)",n)
        if m:
            end=str(int(m[2])+1)
            other=m[1]+end
            if other in ports:
                return n+"-"+end,[n,other]
    return "",[]


PROJECTION="include="+",".join("/*/"+p for p in (
    "link/oper-status","link/oper-status-last-change","link/phy/health/effective-ber",
    "link/phy/health/effective-errors","counters/link/carrier-transitions",
    "counters/qos/port-stats","lldp/neighbor"))


def fixed(kind,args):
    for cmd in info_commands(kind):
        if args.skip_config and cmd=="nv config show":
            continue
        yield ("batch" if cmd==BASE else "info"),cmd
    if args.all:
        for v in VIEWS[kind]:
            yield "batch",BASE+" --view "+v
        if args.projection and kind=="cumulus":
            yield "batch",BASE+" --view "+PROJECTION


def subcommand(p,s):
    return f"{BASE} {p} {s}".rstrip()


def command_pair(cmd,n):
    forms=[("text",cmd),("json",cmd+" -o json")]
    return forms if n%2 else forms[::-1]


def preview(kind,args):
    commands=list(fixed(kind,args))
    if args.ranges:
        commands.extend(("range",subcommand(RANGE[kind],s)) for s in SUFFIX[kind])
    if args.all:
        commands.extend(("per-port",subcommand(NAMES[kind],s)) for s in SUFFIX[kind])
    for role,cmd in commands:
        cmd=shlex.join(cmd.split())
        print(f"{kind:8} {role:9}  {cmd}\n{' '*20}{cmd} -o json")
    for lbl,pcmd,_pfmt in candidate_probe_plan(kind,args):
        print(f"{kind:8} {'ProbeBatch':9}  [{lbl}] {pcmd}")


def capture(kind,target,dest,n,args,control,cancelled):
    raw=dest/"raw"
    raw.mkdir(parents=True)
    ssh=ssh_flags(control)
    count=0
    aborted=False
    ports={}
    with (dest/"commands.csv").open("w",encoding="utf-8",newline="") as log:
        out=csv.writer(log)
        out.writerow(ORDER)
        def pair(role,scope,cmd):
            nonlocal count,aborted,ports
            for fmt,q in command_pair(cmd,n):
                if aborted or cancelled.is_set():
                    aborted=True
                    return
                count+=1
                stem=f"raw/{count:05d}"
                stdout=stem+(".json" if fmt=="json" else ".txt")
                stderr=stem+".stderr"
                stamp=datetime.now(timezone.utc).isoformat(timespec="milliseconds")
                start=time.monotonic()
                try:
                    with (dest/stdout).open("wb") as o,(dest/stderr).open("wb") as e:
                        done=subprocess.run(ssh+[target,shlex.join(q.split())],stdin=subprocess.DEVNULL,
                                            stdout=o,stderr=e,timeout=args.timeout,check=False)
                    rc=done.returncode
                except subprocess.TimeoutExpired:
                    rc=124
                duration=round(1000*(time.monotonic()-start),2)
                data=(dest/stdout).read_bytes()
                err=(dest/stderr).read_bytes()
                status=check_output(rc,data,fmt)
                if status=="ok" and cmd==BASE and fmt=="text":
                    ports=ports_text(data.decode("utf-8","replace"),kind)
                out.writerow([count,role,scope,fmt,q,stamp,duration,rc,status,len(data),len(err),
                              digest(data),digest(err),stdout,stderr])
                log.flush()
                if status!="ok" or count%20==0:
                    print(f"[{kind} r{n:02}] {count} {status} {q}",flush=True)
                if rc in (255,124):
                    aborted=True
                    return
                if args.delay:
                    cancelled.wait(args.delay)
        for role,cmd in fixed(kind,args):
            pair(role,"",cmd)
        samples=pick_ports(ports,args.samples) if args.all else []
        spec,trial=range_pair(ports) if args.ranges else ("",[])
        if spec and not aborted:
            for suffix in SUFFIX[kind]:
                pair("range",spec,subcommand(spec,suffix))
            samples=list(dict.fromkeys(samples+trial))
        print(f"[{kind} r{n:02}] {len(ports)} ports, {len(samples)} reference ports",flush=True)
        for port in samples:
            for suffix in SUFFIX[kind]:
                pair("single",port,subcommand(port,suffix))
        if not aborted:
            for lbl,pcmd,pfmt in candidate_probe_plan(kind,args):
                if aborted or cancelled.is_set():
                    aborted=True
                    break
                count+=1
                stem=f"raw/{count:05d}"
                stdout=stem+(".json" if pfmt=="json" else ".txt")
                stderr=stem+".stderr"
                stamp=utc()
                start=time.monotonic()
                try:
                    with (dest/stdout).open("wb") as o,(dest/stderr).open("wb") as e:
                        done=subprocess.run(ssh+[target,pcmd],stdin=subprocess.DEVNULL,stdout=o,stderr=e,timeout=args.timeout,check=False)
                    rc=done.returncode
                except subprocess.TimeoutExpired:
                    rc=124
                duration=round(1000*(time.monotonic()-start),2)
                data=(dest/stdout).read_bytes()
                err=(dest/stderr).read_bytes()
                st_p=check_output(rc,data,pfmt)
                out.writerow([count,"ProbeBatch",lbl,pfmt,pcmd,stamp,duration,rc,st_p,len(data),len(err),digest(data),digest(err),stdout,stderr])
                log.flush()
                if rc in (255,124):
                    aborted=True
                    break
                if args.delay:
                    cancelled.wait(args.delay)
    dump(dest/"scope.json",{"kind":kind,"host":target.split("@")[-1],"round":n,"samples":samples,
                            "range":spec,"range_ports":trial,"aborted":aborted,
                            "with_links":args.all,"skip_config":args.skip_config,
                            "probe_batch":bool(getattr(args,"probe_batch",False)),
                            "allow_non_nv_probes":bool(getattr(args,"allow_non_nv_probes",False))})
    return not aborted


# 字段提取只认可已知含义。找不到、空值、多个冲突的键均不按 0 处理。
def text_metrics(kind, base, bodies):
    result=dict(base)
    for body in bodies:
        for line in body.splitlines():
            w=line.split()
            if len(w)<2:
                continue
            name=w[0].lower()
            key={"effective-ber":"Effective-BER","effective-error":"Effective-Error",
                 "effective-errors":"Effective-Error","carrier-transitions":"Carrier-Transitions",
                 "carrier-down-count":"Carrier-Down-Count","link-downed":"Link-Downed"}.get(name)
            if key:
                result.setdefault(key,w[1])
            elif name=="oper-status-last-change" and len(w)>=3:
                result.update(Date=w[1],Time=w[2])
            elif name=="qp1-drops":
                if kind=="ib" and len(w)>=3:
                    result.update({"QP1-Drops-Receive":w[1],"QP1-Drops-Transmit":w[2]})
                elif kind=="nvlink":
                    result["QP1-Drops"]=w[1]
            elif "ECN Marked Packets" in line:
                result["ECN-Marked"]=w[-1]
            elif "Pause Frames" in line and len(w)>=4:
                result.update({"PFC-Receive":w[2],"PFC-Send":w[3]})
    return {k:clean(v) for k,v in result.items() if k in FIELDS[kind]}


def norm(k):
    return re.sub(r"[\s_]+","-",str(k).strip().lower())


def split_ports(obj,kind,known):
    result=defaultdict(list)
    def ok(n):
        return isinstance(n,str) and (n in known or re.fullmatch(RX[kind],n))
    def visit(value):
        if isinstance(value,dict):
            for label in ("interface-id","interface","ifname","name","Interface","id"):
                if ok(value.get(label)):
                    result[value[label]].append(value)
                    return
            for k,child in value.items():
                if ok(k):
                    result[k].append(child)
                elif isinstance(child,(dict,list)) and norm(k) not in ("lldp","applied","pending","startup"):
                    visit(child)
        elif isinstance(value,list):
            for item in value:
                visit(item)
    visit(obj)
    return result


def leaves(obj,path=()):
    if isinstance(obj,dict):
        for k,v in obj.items():
            key=norm(k)
            if key not in ("applied","pending","startup","description"):
                yield from leaves(v,path+(key,))
    elif isinstance(obj,list):
        for i,v in enumerate(obj):
            yield from leaves(v,path+(str(i),))
    elif path and obj is not None and not isinstance(obj,bool) and str(obj).strip():
        yield path,clean(obj)


def lookup(path,kind):
    # 规范化分隔符，不以字段顺序或 CLI 文本列号推测方向。
    if path[-1]=="operational":
        path=path[:-1]
    if not path:
        return
    last=path[-1]
    if "lldp" in path or "neighbor" in path:
        if last=="system-name" and "chassis" in path:
            return "Peer"
        if last=="name" and "port" in path:
            return "Peer-Interface"
        return
    if any(x in path for x in ("lane","lanes","pfc-stats","queue","traffic-class","histogram")):
        return
    if last in ("oper-status","operational-status","oper-state") or (
        kind!="cumulus" and path in (("state",),("link","state"),("operational","state"))):
        return "Oper-Status" if kind=="cumulus" else "State"
    if last in ("receive","rx","transmit","tx") and len(path)>1:
        rx=last in ("receive","rx")
        if path[-2]=="qp1-drops":
            return "QP1-Drops-Receive" if rx else "QP1-Drops-Transmit"
        if path[-2]=="ecn-marked-packets" and not rx:
            return "ECN-Marked"
        if path[-2]=="pause-frames":
            return "PFC-Receive" if rx else "PFC-Send"
    return {"eff-ber":"Effective-BER","eff-errs":"Effective-Error","effective-ber":"Effective-BER","effective-error":"Effective-Error",
            "effective-errors":"Effective-Error","carrier-transitions":"Carrier-Transitions",
            "carrier-down-count":"Carrier-Down-Count","link-downed":"Link-Downed","qp1-drops":"QP1-Drops",
            "oper-status-last-change":"timestamp","remote-host":"Peer","remote-port":"Peer-Interface",
            "qp1-drops-receive":"QP1-Drops-Receive","qp1-drops-transmit":"QP1-Drops-Transmit"}.get(last)


def json_metrics(obj,kind):
    values=defaultdict(set)
    paths=defaultdict(set)
    # NVOS IB 25.03.1015 / NVLink 25.02.4354 use an empty choice object.
    # Decode only the observed link.state schema, never guess from physical or logical state.
    if kind in ("ib", "nvlink") and isinstance(obj,dict):
        link=obj.get("link")
        state=link.get("state") if isinstance(link,dict) else None
        if isinstance(state,dict) and len(state)==1:
            token=next(iter(state))
            if token in ("up","down") and state[token]=={}:
                values["State"].add(token)
                paths["State"].add("link/state/"+token)
    for path,v in leaves(obj):
        key=lookup(path,kind)
        if key=="timestamp":
            # 只在原格式明确时拆分，时区和更高精度仍保存在原始证据。
            m=re.fullmatch(r"(\d{4}[-/]\d{2}[-/]\d{2})[T ](\d{2}:\d{2}:\d{2}(?:\.\d+)?)(?:Z|[+-]\d\d:?\d\d)?",v)
            if m:
                for n,part in (("Date",m[1]),("Time",m[2])):
                    values[n].add(part)
                    paths[n].add("/".join(path))
        elif key in FIELDS[kind]:
            values[key].add(v)
            paths[key].add("/".join(path))
    return ({k:next(iter(v)) for k,v in values.items() if len(v)==1},
            {k:" | ".join(sorted(v)) for k,v in paths.items()},
            sorted(k for k,v in values.items() if len(v)>1))


def same(field,a,b):
    if field in ("Oper-Status","State"):
        return a.casefold()==b.casefold()
    if field=="Date":
        return a.replace("-","/")==b.replace("-","/")
    if field in OPTIONAL or field=="Time":
        return a==b
    try:
        x,y=Decimal(a),Decimal(b)
        return x.is_finite() and y.is_finite() and x==y
    except InvalidOperation:
        return False


def diff(field,a,b):
    if not a and not b:
        return "empty_both" if field in OPTIONAL else "unverified"
    if not a:
        return "text_missing"
    if not b:
        return "json_missing"
    return "equal" if same(field,a,b) else "different"


def artifact(base,r,attr):
    rel=r[attr]
    if not re.fullmatch(r"raw/[0-9]{5,}\.(?:txt|json|stderr)",rel):
        raise ValueError("invalid evidence filename")
    path=base/rel
    if path.is_symlink() or path.resolve().parent!=base.resolve()/"raw":
        raise ValueError("unsafe evidence path")
    data=path.read_bytes()
    if digest(data)!=r["sha256" if attr=="stdout" else "stderr_sha256"]:
        raise ValueError("SHA256 mismatch "+rel)
    return data


def minimal(tables,ports,fields,baseline):
    # 仅计算可识别字段的最小集合。值一致性在独立的 differences.csv 验证。
    universe={(p,f) for p in ports for f in fields
              if f not in OPTIONAL or baseline.get(p,{}).get(f)}
    cover={key:{(p,f) for p,row in table.items() for f,v in row.items()
                if v and (p,f) in universe} for key,table in tables.items()}
    # 全口清单的可见性必须保留，不能只看选中单口或用空集合推断覆盖成功。
    cover={key:v for key,v in cover.items() if v}
    total=set().union(*cover.values())
    selected=()
    if total:
        for n in range(1,len(cover)+1):
            selected=next((x for x in itertools.combinations(cover,n)
                           if set().union(*(cover[k] for k in x))==total),())
            if selected:
                break
    missing=sorted(universe-total)
    return selected,missing


def merge(tables,keys):
    merged=defaultdict(dict)
    source=defaultdict(dict)
    conflicts=[]
    for k in keys:
        for p,row in tables[k].items():
            for f,v in row.items():
                if f in merged[p] and not same(f,merged[p][f],v):
                    conflicts.append([p,f,source[p][f],merged[p][f],k,v])
                if f not in merged[p]:
                    merged[p][f]=v
                    source[p][f]=k
    return merged,source,conflicts


def config_equality(text, obj, yaml):
    """Preserve mapping keys, reject duplicates, compare only rev-id numerically."""
    class ConfigLoader(yaml.SafeLoader):
        def construct_mapping(self,node,deep=False):
            result={}
            for key,value in node.value:
                if not isinstance(key,yaml.ScalarNode) or key.value in result or key.value=="<<":
                    raise ValueError("ambiguous config key")
                result[key.value]=self.construct_object(value,deep=deep)
            return result
    # Keep decimal input exact. Other YAML scalars still follow SafeLoader.
    ConfigLoader.add_constructor("tag:yaml.org,2002:float",
        lambda loader,node: Decimal(loader.construct_scalar(node)))
    left=yaml.load(text,Loader=ConfigLoader)
    if not isinstance(left,list) or not isinstance(obj,list):
        return False
    if not any(isinstance(x,dict) and isinstance(x.get("set"),dict) for x in left):
        return False
    def same_node(a,b,path=()):
        if type(a)!=type(b):
            return False
        if isinstance(a,dict):
            return a.keys()==b.keys() and all(same_node(v,b[k],path+(k,)) for k,v in a.items())
        if isinstance(a,list):
            return len(a)==len(b) and all(same_node(x,y,path+(i,)) for i,(x,y) in enumerate(zip(a,b)))
        if isinstance(a,Decimal):
            if not (a.is_finite() and b.is_finite()):
                return False
            if path[-2:]!=("header","rev-id"):
                return str(a)==str(b)
        return a==b
    return same_node(left,obj)


def hybrid_projection(out,scope,fields,baseline,batch,port_counters):
    """Keep the pure batch result. Only add actual per-port QoS evidence."""
    rows=[]
    checks=[]
    for port in scope["samples"]:
        row=dict(batch.get(port,{}))
        counters=port_counters.get(port,[])
        if len(counters)==1:
            uid,data=counters[0]
            for key in ("ECN-Marked","PFC-Receive","PFC-Send"):
                if not row.get(key) and data.get(key):
                    row[key]=data[key]
                    checks.append([port,key,uid])
        rows.append([scope["host"],port]+[row.get(f,"") for f in fields])
    write_csv(out/"hybrid.csv",["Hostname","Interface"]+fields,rows)
    write_csv(out/"hybrid-source.csv",["port","field","single_command_id"],checks)
    counts=defaultdict(int)
    for row in rows:
        for key,value in zip(fields,row[2:]):
            counts[diff(key,baseline.get(row[1],{}).get(key,""),value)]+=1
    return {"rows":len(rows),"supplemented":len(checks),"comparison":dict(counts)}


def analyze(base,out):
    out.mkdir(parents=True,exist_ok=True)
    scope=json.loads((base/"scope.json").read_text())
    kind=scope["kind"]
    fields=FIELDS[kind]
    records=read_csv(base/"commands.csv")
    samples=scope["samples"]
    ports={}
    text=defaultdict(list)
    single={}
    port_counters=defaultdict(list)
    batch={}
    ranges={}
    traces=[]
    invalid=[]
    for r in records:
        raw=artifact(base,r,"stdout")
        artifact(base,r,"stderr")
        if r["status"]!="ok":
            invalid.append([r["id"],r["command"],r["status"]])
            continue
        if r["format"]=="text" and r["command"]==BASE:
            ports=ports_text(raw.decode("utf-8","replace"),kind)
        if r["format"]=="text" and r["role"]=="single":
            text[r["scope"]].append(raw.decode("utf-8","replace"))
    known=set(ports)
    for r in records:
        if r["status"]!="ok" or r["format"]!="json" or r["role"] not in ("batch","range","single"):
            continue
        obj=data_json(artifact(base,r,"stdout"))
        byport=split_ports(obj,kind,known)
        if r["role"]=="single":
            if not byport:
                byport={r["scope"]:[obj]}
            else:
                byport={p:v for p,v in byport.items() if p==r["scope"]}
        dest={"single":single,"batch":batch,"range":ranges}[r["role"]]
        table=dest[r["id"]]={}
        for p,items in byport.items():
            table[p],paths,ambiguous=json_metrics(items[0] if len(items)==1 else items,kind)
            if (kind=="cumulus" and r["role"]=="single" and p==r["scope"] and
                    r["command"]==subcommand(p,"counter")+" -o json"):
                port_counters[p].append((r["id"],table[p]))
            for field,path in paths.items():
                traces.append([r["id"],p,field,"ambiguous" if field in ambiguous else "mapped",path,table[p].get(field)])
    write_csv(out/"json_paths.csv",["id","port","field","status","paths","value"],traces)
    text_rows={p:text_metrics(kind,ports.get(p,{}),text[p]) for p in samples}
    coverage=[]
    for source,tables in [("batch",batch),("range",ranges)]:
        for uid,table in tables.items():
            expected=known if source=="batch" else set(scope["range_ports"])
            coverage.append([uid,source,len(expected),len(set(table)&expected),
                             " ".join(sorted(expected-set(table),key=nat)),
                             " ".join(sorted(set(table)-expected,key=nat))]+[
                sum(bool(table[p].get(f)) for p in expected & table.keys()) for f in fields])
    write_csv(out/"coverage.csv",["id","role","expected","recognized","missing_ports","extra_ports"]+fields,coverage)
    keys,missing=minimal(batch,known,fields,ports)
    multi,src,conflicts=merge(batch,keys)
    # 单口路线的状态和对端只取原始 nv show interface 的 JSON。严禁借用其他批量视图填空。
    aux={r["id"]:{p:{k:v for k,v in row.items() if k in ("State","Oper-Status","Peer","Peer-Interface")}
                 for p,row in batch.get(r["id"],{}).items()} for r in records if r["command"]==BASE+" -o json"}
    aux.update(single)
    one,one_src,extra=merge(aux,aux.keys())
    ranges_merge,_,range_conflicts=merge(ranges,ranges.keys())
    _,_,all_conflicts=merge(batch,batch.keys())
    write_csv(out/"conflicts.csv",["port","field","first_id","first","other_id","other"],
              all_conflicts+extra+range_conflicts)
    # 旧字段投影。候选缺失时留空，不将旧数据复制进新数据。
    lines=[]
    range_rows=[]
    model=[]
    for p in samples:
        for f in fields:
            a=text_rows[p].get(f,"")
            b=one.get(p,{}).get(f,"")
            c=multi.get(p,{}).get(f,"")
            lines.append([p,f,a,b,diff(f,a,b),one_src.get(p,{}).get(f,""),c,diff(f,a,c),src.get(p,{}).get(f,"")])
            if p in scope["range_ports"] and f not in OPTIONAL|{"State","Oper-Status"}:
                v=ranges_merge.get(p,{}).get(f,"")
                range_rows.append([p,f,a,v,diff(f,a,v)])
    inventory_checks=[]
    for p,row in ports.items():
        for name,old in row.items():
            got=multi.get(p,{}).get(name,"")
            inventory_checks.append([p,name,old,got,diff(name,old,got)])
    write_csv(out/"all_ports.csv",["port","field","text","batch","comparison"],inventory_checks)
    inventory_diffs=sum(x[-1] not in ("equal","empty_both") for x in inventory_checks)
    extra_ports=set(multi)-known
    write_csv(out/"differences.csv",["port","field","text","single","single_result","single_id",
                                     "batch","batch_result","batch_id"],lines)
    write_csv(out/"range.csv",["port","field","text","range","comparison"],range_rows)
    for label,table in (("text",text_rows),("single",one),("batch",multi)):
        projection=[]
        for p in samples:
            evidence={}
            for f in fields:
                val=table.get(p,{}).get(f)
                if label=="text":
                    refs=[r["id"] for r in records if r["format"]=="text" and (
                        r["command"]==BASE if f in OPTIONAL|{"State","Oper-Status"} else r["scope"]==p)]
                else:
                    refs=[(one_src if label=="single" else src).get(p,{}).get(f)]
                evidence[CANON[f]]={"value":val or None,"quality":"present" if val else "unverified",
                                    "command_ids":[i for i in refs if i]}
            model.append({"schema_version":1,"device":scope["host"],"family":kind,"round":scope["round"],
                          "source":label,"interface":p,"fields":evidence})
            if p in table:
                projection.append([scope["host"],p]+[evidence[CANON[f]]["value"] or "" for f in fields])
        write_csv(out/(label+".csv"),["Hostname","Interface"]+fields,projection)
    with (out/"sample.jsonl").open("w",encoding="utf-8") as f:
        for row in model:
            f.write(json.dumps(row,ensure_ascii=False)+"\n")
    def counts(index):
        return {val:sum(r[index]==val for r in lines) for val in sorted({r[index] for r in lines})}
    legacy_extra=sorted([p for p in ports if kind=="cumulus" and not re.fullmatch(RX[kind],p)])
    summary={"inventory_diffs":inventory_diffs,"unexpected_candidate_ports":sorted(extra_ports),
             "legacy_peer_matched_ports":legacy_extra,"kind":kind,"round":scope["round"],"expected_ports":len(ports),"sample_ports":samples,
             "aborted":scope["aborted"],"candidate_ids":list(keys),
             "candidate_commands":[r["command"] for r in records if r["id"] in keys],
             "candidate_wall_ms":round(sum(float(r["wall_ms"]) for r in records if r["id"] in keys),2),
             "missing_port_fields":len(missing),"missing_by_field":{f:sum(field==f for p,field in missing) for f in fields},
             "selected_conflicts":len(conflicts),"reference_conflicts":len(extra),
             "single_result":counts(4),"batch_result":counts(7),"failed_or_empty":invalid,
             "range_observed":bool(range_rows),"range_unmatched":sum(x[-1]!="equal" for x in range_rows)}
    summary["assessment"]="candidate_only" if (known and samples and keys and not missing
          and not scope["aborted"] and not conflicts and not extra and not legacy_extra and not inventory_diffs and not extra_ports
          and all(r[i] in ("equal","empty_both") for r in lines for i in (4,7))
          and not any(r["status"]!="ok" for r in records if r["role"]=="single" or
                      r["command"] in (BASE,BASE+" -o json"))) else "review_required"
    if kind=="cumulus":
        summary["hybrid"]=hybrid_projection(out,scope,fields,text_rows,multi,port_counters)
    write_csv(out/"missing.csv",["port","field"],missing)
    dump(out/"summary.json",summary)
    return summary


def load_consumer(root):
    import runpy
    mod=(root/"monitor"/"generate-monitor-html.py").resolve(strict=True)
    old=sys.argv
    sys.dont_write_bytecode=True
    try:
        sys.argv=[str(mod)]
        g=runpy.run_path(str(mod),run_name="nv_offline_consumer")
    finally:
        sys.argv=old
    return g,digest(mod.read_bytes())


def consume(consumer,out,kind,threshold):
    g,sha=consumer
    key=PREFIX[kind]
    # 单快照冻结时间，三条路线相同上下文。没有历史或光模块上下文时不伪造它们。
    ts=datetime(2026,1,1)
    options={} if threshold is None else {"ber_threshold":threshold}
    res={"module_sha256":sha,"ber_threshold":str(threshold) if options else None,
         "ber_threshold_mode":"explicit" if options else "native",
         "scope":"one isolated link snapshot"}
    routes=["text","single","batch"]
    if kind=="cumulus" and (out/"hybrid.csv").is_file():
        routes.append("hybrid")
    for route in routes:
        path=out/(route+".csv")
        rows=read_csv(path)
        headers,data=g["load_csv_snap"](path)
        meta={}
        if data:
            g["build_link_content"]([(ts,path,data)],headers,data,ts,g[key+"_DIFF_HOURS"],
                g[key+"_WATCH_FIELDS"],domain=key.lower(),meta_out=meta,
                show_transceiver_temp=kind!="nvlink",**options)
        exp=g["export_link_csv_text"](meta,problems_only=True) if data else ""
        (out/(route+"_problems.csv")).write_bytes(exp.encode())
        problems=sorted([[item["cells"][0],item["cells"][meta["export_headers"].index("Interface")],
                          sorted(item["problems"])] for item in meta.get("export_rows",[]) if item["has_problem"]])
        res[route]={"input":len(rows),"accepted":len(data),
                    "ports":sorted([list(k) for k in data]),"counts":meta.get("problem_counts",{}),
                    "problems":problems,"export_sha256":digest(exp.encode())}
    for route in routes[1:]:
        old=res["text"]
        candidate=res[route]
        res[route+"_vs_text"]={k:old[k]==candidate[k] for k in ("ports","counts","problems","export_sha256")}
    dump(out/"consumer.json",res)
    return res




# sw-info 的所有 nv 命令。平台识别与正文重复的同一命令共用一次成对采集。
def info_commands(kind):
    return (["nv show platform"] + ["nv show "+s for s in INFO] +
            ["nv show system version",BASE,"nv config show"] + ["nv show "+s for s in EXTRA[kind]])


def table_rows(text):
    lines=text.splitlines()
    for i,line in enumerate(lines):
        if i==0 or not re.fullmatch(r"[\s-]+",line):
            continue
        runs=list(re.finditer(r"-{2,}",line))
        if len(runs)<2:
            continue
        starts=[m.start() for m in runs]+[None]
        cells=list(zip(starts,starts[1:]))
        headers=[norm(lines[i-1][a:b]) for a,b in cells]
        result={}
        for raw in lines[i+1:]:
            if not raw.strip():
                if result:
                    break
                continue
            parts=[clean(raw[a:b]) for a,b in cells]
            if parts[0] and parts[0] not in result:
                result[parts[0]]=dict(zip(headers[1:],parts[1:]))
        return result
    return {}


def scalar_text(body):
    result={}
    for line in body.splitlines():
        parts=line.strip().split(None,1)
        if len(parts)==2 and re.fullmatch(r"[A-Za-z][\w-]*",parts[0]):
            result.setdefault(norm(parts[0]),re.split(r"\s{2,}",parts[1])[0].strip())
    return result


def keyed(data,key):
    if not isinstance(data,dict):
        return None
    v=data.get(key)
    if isinstance(v,dict) and set(v)=={"operational"}:
        v=v["operational"]
    if isinstance(v,dict) and len(v)==1 and next(iter(v.values()))=={}:
        v=next(iter(v.keys()))
    return None if isinstance(v,(list,dict)) or v is None else str(v)


def info_ports(text,kind):
    found={}
    for line in text.splitlines():
        parts=line.split()
        if len(parts)<2 or not re.fullmatch(r"[A-Za-z0-9][\w.:@/-]*",parts[0]):
            continue
        if kind=="cumulus" and parts[0].startswith("swp") and len(parts)>2 and parts[1].lower() in ("up","down"):
            found[parts[0]]=parts[2].lower()
        elif kind!="cumulus" and re.fullmatch(RX[kind],parts[0]):
            found[parts[0]]=parts[1].lower()
    return found


def root_interfaces(obj):
    for name in ("data","operational","interface","operational"):
        if isinstance(obj,dict) and isinstance(obj.get(name),(dict,list)):
            obj=obj[name]
    if isinstance(obj,list):
        return {str(x.get("interface-id") or x.get("interface") or x.get("name")):x
                for x in obj if isinstance(x,dict)}
    return obj if isinstance(obj,dict) else {}


def validate_values(kind,cmd,text,obj):
    # 只证明列出的键相等。表格截断、单位和表示方式变化均留给人工复核。
    detail=[]
    def compare(field,a,b):
        if a is None and b is None:
            return
        if a is None or b is None:
            status="missing_in_text" if a is None else "missing_in_json"
        else:
            x,y=clean(a),clean(b)
            status="equal" if x==y else "different"
            if status=="different" and re.fullmatch(r"[+-]?[0-9]+(?:\.[0-9]+)?",x) and re.fullmatch(r"[+-]?[0-9]+(?:\.[0-9]+)?",y):
                if Decimal(x)==Decimal(y):
                    status="equal"
        detail.append((field,status))
    scalar={"nv show platform":["system-type","serial-number","asic-model","part-number","system-mac"],
            "nv show system version":["product-release"],"nv show system health":["status","status-led"],
            "nv show system image":["current","next"]}
    if cmd in scalar:
        a=scalar_text(text)
        for fld in scalar[cmd]:
            compare(fld,a.get(fld),keyed(obj,fld))
    elif cmd==BASE:
        a=info_ports(text,kind)
        b=root_interfaces(obj)
        keys={n for n in b if (n.startswith("swp") if kind=="cumulus" else re.fullmatch(RX[kind],n))}
        for p in sorted(set(a)|keys,key=nat):
            state=json_metrics(b[p],kind)[0].get("Oper-Status" if kind=="cumulus" else "State") if p in b else None
            compare(p+"/state",a.get(p),state)
    elif cmd in ("nv config show","nv show platform transceiver detail"):
        if not isinstance(obj,(dict,list)):
            return "unmapped",detail
        try:
            import yaml
            if cmd=="nv config show":
                same_tree=config_equality(text,obj,yaml)
                detail.append(("config_structure_and_values","equal" if same_tree else "different"))
            else:
                body=yaml.safe_load(text)
                if not isinstance(body,dict) or not isinstance(obj,dict):
                    return "unmapped",detail
                for key in sorted(set(map(str,body))|set(obj)):
                    compare(key+"/present",1 if key in body else None,1 if key in obj else None)
                    d1,d2=body.get(key),obj.get(key)
                    if isinstance(d1,dict) and isinstance(d2,dict):
                        for fld in ("vendor-name","vendor-sn","vendor-pn","identifier","status","temperature"):
                            compare(key+"/"+fld,keyed(d1,fld),keyed(d2,fld))
                        x,y=d1.get("temperature"),d2.get("temperature")
                        if isinstance(x,dict) and isinstance(y,dict):
                            for fld in ("temperature","value","high-alarm","low-alarm","current"):
                                compare(key+"/temperature/"+fld,keyed(x,fld),keyed(y,fld))
        except ImportError:
            return "needs_pyyaml",detail
        except Exception:
            return "yaml_review",detail
    elif isinstance(obj,dict):
        labels={"hw-version":"hardware-version","actual-fw":"actual-firmware",
                "cur-temp-(°c)":"current","crit-temp":"crit","max-temp":"max","min-temp":"min",
                "fw-source":"fw-source","part-number":"part-number","as":"remote-as",
                "ib-subnet":"ib-subnet","guid":"guid","lid":"lid","state":"state",
                "type":"type","model":"model","serial":"serial","status":"status"}
        rows=table_rows(text)
        if not rows:
            return "unmapped",detail
        for item in sorted(set(rows)|set(obj)):
            compare(item+"/present",1 if item in rows else None,1 if item in obj else None)
            if item in rows and item in obj:
                for label,val in rows[item].items():
                    if label in labels and val and val.lower() not in ("n/a","-"):
                        entry=obj[item]
                        mapped=keyed(entry,labels[label])
                        if cmd=="nv show vrf default router bgp neighbor" and label=="state" and mapped is None:
                            mapped=keyed(entry,"session-state")
                        if cmd=="nv show ib device" and isinstance(entry,dict):
                            if kind=="nvlink" and label=="ib-subnet" and mapped is None:
                                mapped=keyed(entry,"subnet")
                            nested=entry.get("ib-subnet")
                            if kind=="ib" and isinstance(nested,dict) and len(nested)==1:
                                subnet,item_data=next(iter(nested.items()))
                                if label=="ib-subnet":
                                    mapped=subnet
                                elif label in ("guid","lid"):
                                    mapped=keyed(item_data,label)
                        compare(item+"/"+label,val,mapped)
    if not detail:
        return "unmapped",detail
    if any(status!="equal" for _,status in detail):
        return "different",detail
    return ("keys_only" if all(n.endswith("/present") for n,s in detail) else "checked_fields_equal"),detail


INFO_HEADERS=["platform","round","command","text_id","json_id","text_status","json_status",
              "text_bytes","json_bytes","text_ms","json_ms","comparison","checks","differences"]


def validate_info(base,out,scope,consumer):
    out.mkdir(parents=True,exist_ok=True)
    kind=scope["kind"]
    records=read_csv(base/"commands.csv")
    by_cmd=defaultdict(list)
    for r in records:
        by_cmd[r["command"]].append(r)
    summary=dict(required=len(info_commands(kind)),pairs_complete=0,missing=0,skipped=0,failed=0,
                 verified=0,changed=0,other=0)
    table=[]
    checks=[]
    text_sections=[]
    key_data={}
    for cmd in info_commands(kind):
        rows=[by_cmd[cmd],by_cmd[cmd+" -o json"]]
        a,b=[x[0] if len(x)==1 else {} for x in rows]
        detail=[]
        raw={}
        obj=None
        for label,r in (("text",a),("json",b)):
            if r:
                raw[label]=artifact(base,r,"stdout")
                artifact(base,r,"stderr")
        body=raw.get("text",b"").decode("utf-8","replace")
        if a.get("status")=="ok":
            text_sections.append("\n"+"#"*52+"\n# Execute Command: "+cmd+"\n"+"#"*52+"\n"+body+"\n")
        if a and b:
            summary["pairs_complete"]+=1
        if cmd=="nv config show" and scope.get("skip_config") and not a and not b:
            status="skipped_by_request"
            summary["skipped"]+=1
        elif not a or not b:
            status="pair_missing_or_duplicate"
            summary["missing"]+=1
        elif a["status"] not in ("ok","empty") or b["status"] not in ("ok","empty_json"):
            status="collection_error"
            summary["failed"]+=1
        elif b["status"]=="empty_json" or not body.strip() or clean(body).lower().rstrip(".") in ("no data","no data available"):
            status="empty_review"
            summary["other"]+=1
        else:
            try:
                obj=data_json(raw["json"])
                status,detail=validate_values(kind,cmd,body,obj)
                if cmd in (BASE,"nv show platform","nv show system version","nv show system health"):
                    key_data[cmd]=obj
            except Exception as exc:
                status="parse_review_"+type(exc).__name__
            summary["verified" if status=="checked_fields_equal" else "changed" if status=="different" else "other"]+=1
        checks.extend([cmd,n,s] for n,s in detail)
        table.append([kind,scope["round"],cmd,a.get("id"),b.get("id"),a.get("status"),b.get("status"),
                      a.get("bytes"),b.get("bytes"),a.get("wall_ms"),b.get("wall_ms"),status,len(detail),
                      sum(1 for _,s in detail if s!="equal")])
    write_csv(out/"info-coverage.csv",INFO_HEADERS,table)
    write_csv(out/"info-checks.csv",["command","field","comparison"],checks)
    family={"ib":"IB","nvlink":"NVLINK","cumulus":"ETH"}[kind]
    model=keyed(key_data.get("nv show platform"),"system-type") or "unknown"
    body="Device:       "+scope["host"]+"\nSwitch Type:  "+family+" ("+model+")\n"+"".join(text_sections)
    (out/"nv-only-text.txt").write_text(body,encoding="utf-8")
    summary["model"]=model
    summary["version"]=keyed(key_data.get("nv show system version"),"product-release")
    summary["collection_complete"]=summary["required"]==summary["pairs_complete"] and not summary["failed"]
    if consumer:
        g,sha=consumer
        try:
            parsed=g["parse_info_file"](scope["host"],body)
            comparison={}
            for fld,cmd,js in [("model","nv show platform","system-type"),("serial","nv show platform","serial-number"),
                               ("asic","nv show platform","asic-model")]:
                got=keyed(key_data.get(cmd),js)
                if got:
                    comparison[fld]=parsed.get(fld)==got
            ports=root_interfaces(key_data.get(BASE))
            wanted=[v for n,v in ports.items() if (n.startswith("swp") if kind=="cumulus" else re.fullmatch(RX[kind],n))]
            if wanted:
                def up(v):
                    m=json_metrics(v,kind)[0]
                    if kind=="cumulus":
                        return m.get("Oper-Status")=="up"
                    return m.get("State")=="up" and isinstance(v,dict) and keyed(v.get("link"),"logical-state")=="Active"
                comparison["interfaces_total"]=parsed.get("interfaces_total")==len(wanted)
                comparison["interfaces_up"]=parsed.get("interfaces_up")==sum(map(up,wanted))
            summary["info_consumer"]={"source_sha256":sha,"text_vs_json":comparison}
            summary["consumer_review"]=not comparison or not all(comparison.values())
        except Exception as exc:
            summary["info_consumer"]={"error":type(exc).__name__}
            summary["consumer_review"]=True
    dump(out/"info-report.json",summary)
    return summary,table


def existing_targets(path):
    # 只允许字面量。绝不 import 或执行另一个脚本。
    import ast
    items=[x for x in ast.parse(path.read_bytes()).body if isinstance(x,ast.Assign)
           and isinstance(x.targets[0],ast.Name) and x.targets[0].id=="TARGETS"]
    if len(items)!=1:
        raise ValueError()
    config=ast.literal_eval(items[0].value)
    if not isinstance(config,dict) or not set(config)<=set(TARGETS) or not all(isinstance(t,str) for t in config.values()):
        raise ValueError()
    return {k:t for k,t in config.items() if t}


def parallel_capture(targets, run, args):
    """One worker per target, private SSH socket, serial rounds and commands."""
    workers=min(args.jobs,len(targets))
    cancelled=threading.Event()
    started=time.monotonic()
    print(f"并行设备数上限 {workers}，单设备串行，每台 {args.rounds} 轮",flush=True)

    def collect(key,target,control):
        entry=args.csv_index.get(key)
        kind=entry["kind"] if entry else key
        options=copy.copy(args)
        if entry and not entry["links"]:
            options.all=options.ranges=options.projection=False
        root=run/key if entry else run
        begin=time.monotonic()
        result={"key":key,"kind":kind,"complete":False,"rounds_recorded":0,"errors":[]}
        try:
            for n in range(1,args.rounds+1):
                if cancelled.is_set():
                    result["errors"].append("interrupted")
                    break
                dest=root/kind/f"r{n:02d}"
                ok=capture(kind,target,dest,n,options,control,cancelled)
                result["rounds_recorded"]=n
                if not ok:
                    result["errors"].append(f"round_{n}_aborted")
                    break
        except Exception as exc:
            # Keep partial raw files without disclosing command output or credentials.
            result["errors"].append(type(exc).__name__)
        finally:
            if control.exists():
                try:
                    done=subprocess.run(["ssh","-S",str(control),"-O","exit",target],
                        stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10)
                    if done.returncode:
                        result["errors"].append("ssh_cleanup_failed")
                except (OSError,subprocess.SubprocessError) as exc:
                    result["errors"].append("ssh_cleanup_"+type(exc).__name__)
        result["elapsed_seconds"]=round(time.monotonic()-begin,3)
        result["complete"]=not result["errors"] and result["rounds_recorded"]==args.rounds
        if not result["complete"]:
            print(f"[{kind}] 采集或清理异常 {result['errors']}",file=sys.stderr,flush=True)
        return result

    devices=[]
    with tempfile.TemporaryDirectory(prefix="nv-",dir="/tmp") as sockets:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            try:
                tasks=[pool.submit(collect,k,t,Path(sockets)/k) for k,t in targets.items()]
                devices=[f.result() for f in tasks]
            except BaseException:
                cancelled.set()
                raise
    status={"csv":bool(args.csv_index),"input_sha256":getattr(args,"input_sha256",None),"workers":workers,"rounds_requested":args.rounds,"devices":devices,
            "elapsed_seconds":round(time.monotonic()-started,3)}
    dump(run/"capture-status.json",status)
    print(f"采集阶段用时 {status['elapsed_seconds']} 秒。命令结果另见 commands.csv。",flush=True)
    return status


def host_key(target):
    host=target.rsplit("@",1)[-1].casefold().rstrip(".")
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        return host


def ssh_flags(control):
    # 只使用 OpenSSH 的既有免密身份与 known_hosts，禁用交互、端口转发与代理转发。
    return ["ssh","-T","-o","BatchMode=yes","-o","StrictHostKeyChecking=yes",
         "-o","ForwardAgent=no","-o","ClearAllForwardings=yes","-o","ConnectTimeout=10",
         "-o","ServerAliveInterval=10","-o","ServerAliveCountMax=2",
         "-o","ControlMaster=auto","-o","ControlPersist=45","-S",str(control)]


# CSV runs compare equal inventories in separate, timed phases. No CSV field is a command.
SWITCHES={"eth":"cumulus","eth_spx":"cumulus","spx":"cumulus","spx_leaf":"cumulus","spx_spine":"cumulus","ib":"ib","nvl":"nvlink"}
OPTICS="nv show platform transceiver detail"
DETAIL=BASE+" --view detail"


def inventory(path,c_user,n_user):
    for user in (c_user,n_user):
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}",user):
            raise ValueError("无效的 SSH 用户名")
    rows=[]
    skipped=Counter()
    ips={}
    names=set()
    excluded=set()
    with path.open(encoding="utf-8-sig",newline="") as f:
        reader=csv.reader(f,strict=True)
        headers=[x.strip().lower() for x in next(reader,[])]
        keys=["hostname","type","eth0_ip"]
        for k in keys:
            if headers.count(k)!=1:
                raise ValueError("表头需唯一包含 "+k)
        cols=[headers.index(k) for k in keys]
        for row in reader:
            if not any(x.strip() for x in row):
                continue
            n=reader.line_num
            if len(row)<=max(cols):
                raise ValueError(f"第 {n} 行缺少必需列")
            name,typ,ip=[row[i].strip() for i in cols]
            typ=typ.lower()
            if typ not in SWITCHES:
                skipped[typ or "(blank)"]+=1
                if typ in ("server","server_ufm","ufm_server","ufm"):
                    try:
                        excluded.add(str(ipaddress.ip_address(ip)))
                    except ValueError:
                        pass
                continue
            if not name or name.casefold() in names or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,254}",name):
                raise ValueError(f"第 {n} 行交换机名称无效或重复")
            names.add(name.casefold())
            try:
                addr=ipaddress.ip_address(ip)
                if "%" in ip or getattr(addr,"ipv4_mapped",None) is not None or addr.is_unspecified or addr.is_multicast or addr.is_loopback or addr.is_link_local:
                    raise ValueError()
            except ValueError:
                raise ValueError(f"第 {n} 行交换机 eth0_ip 无效")
            ip=str(addr)
            if ip in ips:
                raise ValueError(f"交换机 IP 重复，第 {ips[ip]} 和 {n} 行")
            ips[ip]=n
            kind=SWITCHES[typ]
            user=c_user if kind=="cumulus" else n_user
            rows.append(dict(id=f"d{n:06}",hostname=name,type=typ,ip=ip,kind=kind,
                             target=user+"@"+ip,links=typ!="eth"))
    if not rows:
        raise ValueError("CSV 无可采集的交换机")
    if excluded.intersection(ips):
        raise ValueError("同一 IP 同时标为交换机与服务器，已停止")
    return rows,skipped


def utc():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def fixed_plan(d,phase,skip):
    kind=d["kind"]
    if phase=="legacy":
        yield "Device","nv show platform"  # sw-info.sh 的平台识别
    for cmd in info_commands(kind):
        if skip and cmd=="nv config show":
            continue
        if phase=="candidate" and d["links"] and cmd in (OPTICS,BASE):
            continue
        yield "Device",cmd
    if not d["links"]:
        return
    if phase=="legacy":
        yield "Link","nv show platform"
        yield "Link",BASE
    else:
        yield "Link",OPTICS
        if kind=="cumulus":
            yield "Link",BASE+" --view ber"
            yield "Link",BASE+" --view counters"
        yield "Link",DETAIL


def port_suffixes(kind,phase):
    if phase=="legacy" or kind=="cumulus":
        return SUFFIX[kind]
    return ["counter"] if kind=="ib" else []


def csv_phase_plan(d, phase, args):
    fmt = "text" if phase == "legacy" else "json"
    suffix = " -o json" if fmt == "json" else ""
    fixed_items = [
        (group, cmd, fmt, cmd + suffix)
        for group, cmd in fixed_plan(d, phase, args.skip_config)
    ]
    per_port_suffixes = list(port_suffixes(d["kind"], phase)) if d["links"] else []
    probes = candidate_probe_plan(d["kind"], args) if phase == "candidate" else []
    return fixed_items, per_port_suffixes, probes


def check_output(rc,data,fmt):
    if rc:
        return "timeout" if rc==124 else "ssh_error" if rc==255 else "command_error"
    if not data.strip():
        return "empty"
    if fmt=="json":
        try:
            obj=data_json(data)
            if obj is None or obj=={} or obj==[]:
                return "empty_json"
            if isinstance(obj,dict) and obj.get("error") and len(obj)<4:
                return "json_error"
        except (ValueError,RecursionError):
            return "invalid_json"
    elif re.search(rb"(?im)^\s*(?:error:|usage: nv|invalid command|unknown command)",data):
        return "cli_error"
    elif data.strip().lower() in (b"no data",b"no data."):
        return "empty"
    return "ok"


def close_master(control,target):
    if control.exists():
        subprocess.run(["ssh","-S",str(control),"-O","exit",target],stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10,check=True)


def _probe_summary(probe_results):
    probe_ok = sum(1 for p in probe_results if p["status"] == "ok")
    probe_failed = sum(1 for p in probe_results if p["status"] != "ok")
    probe_status = "failed" if probe_failed else ("ok" if probe_ok else "none")
    return probe_ok, probe_failed, probe_status


def probe_device(d, phase, folder, ctrl, args, stop, rec):
    _, _, probes = csv_phase_plan(d, phase, args)
    if not probes:
        return rec
    dest = folder / d["id"]
    if (
        stop.is_set()
        or not (dest / "commands.csv").is_file()
        or not (dest / "raw.zip").is_file()
        or any(tok in ("ConnectionError", "InterruptedError") for tok in rec["errors"].split())
    ):
        return rec
    ssh = ssh_flags(ctrl)
    base_calls = int(rec["calls"])
    stats = Counter()
    probe_results = []
    probe_begin = time.monotonic()
    try:
        with zipfile.ZipFile(dest / "raw.zip", "a", compression=zipfile.ZIP_STORED) as raw, \
                (dest / "commands.csv").open("a", encoding="utf-8", newline="") as f:
            log = csv.writer(f)
            for lbl, pcmd, pfmt in probes:
                if stop.is_set() or ((base_calls + stats["probe_calls"]) and args.delay and stop.wait(args.delay)):
                    raise InterruptedError()
                stamp = utc()
                t0 = time.monotonic()
                try:
                    res = subprocess.run(
                        ssh + [d["target"], pcmd],
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        timeout=args.timeout,
                        check=False,
                    )
                    rc, data, err = res.returncode, res.stdout, res.stderr
                except subprocess.TimeoutExpired as exc:
                    rc, data, err = 124, exc.stdout or b"", exc.stderr or b""
                ms = round((time.monotonic() - t0) * 1000, 3)
                state = check_output(rc, data, pfmt)
                stats["probe_calls"] += 1
                stats["probe_ms"] += ms
                stats["probe_bytes"] += len(data)
                i = base_calls + stats["probe_calls"]
                stem = f"{i:05}-probe-{lbl}"
                name = stem + (".json" if pfmt == "json" else ".txt")
                err_name = stem + ".stderr"
                raw.writestr(name, data)
                raw.writestr(err_name, err)
                log.writerow([
                    i, "ProbeBatch", lbl, pfmt, pcmd, stamp, ms, rc, state,
                    len(data), len(err), digest(data), digest(err), name, err_name,
                ])
                f.flush()
                probe_results.append(dict(
                    label=lbl, command=pcmd, format=pfmt, rc=rc, status=state,
                    wall_ms=ms, bytes=len(data), err_bytes=len(err),
                ))
                if rc in (124, 255):
                    break
    finally:
        probe_elapsed_s = round(time.monotonic() - probe_begin, 4)
        try:
            close_master(ctrl, d["target"])
        except (OSError, subprocess.SubprocessError):
            pass
    probe_ok, probe_failed, probe_status = _probe_summary(probe_results)
    rec["probe_calls"] = int(stats["probe_calls"])
    rec["probe_ms"] = round(stats["probe_ms"], 3)
    rec["probe_bytes"] = int(stats["probe_bytes"])
    rec["probe_elapsed_s"] = probe_elapsed_s
    rec["probe_ok"] = probe_ok
    rec["probe_failed"] = probe_failed
    rec["probe_status"] = probe_status
    rec["probe_results"] = probe_results
    interfaces = []
    status_path = dest / "status.json"
    if status_path.is_file():
        try:
            interfaces = json.loads(status_path.read_text(encoding="utf-8")).get("interfaces", [])
        except (OSError, ValueError):
            interfaces = []
    dump(status_path, dict(rec, interfaces=interfaces))
    return rec


def measure_device(d,phase,n,folder,ctrl,args,stop,*,run_probes=True):
    begin=time.monotonic()
    started=utc()
    dest=folder/d["id"]
    dest.mkdir()
    kind=d["kind"]
    fmt="text" if phase=="legacy" else "json"
    ports=[]
    stats=Counter()
    probe_results=[]
    errors=[]
    elapsed_s=None
    conn_aborted=False
    ssh=ssh_flags(ctrl)
    fixed_items,per_port_suffixes,probes=csv_phase_plan(d,phase,args)
    try:
        with zipfile.ZipFile(dest/"raw.zip","x",compression=zipfile.ZIP_STORED) as raw, \
                (dest/"commands.csv").open("x",encoding="utf-8",newline="") as f:
            log=csv.writer(f)
            log.writerow(ORDER)

            def execute(group,cmd,port=""):
                if stop.is_set() or (stats["calls"] and args.delay and stop.wait(args.delay)):
                    raise InterruptedError()
                q=cmd+(" -o json" if fmt=="json" else "")
                stamp=utc()
                t0=time.monotonic()
                try:
                    res=subprocess.run(ssh+[d["target"],shlex.join(q.split())],stdin=subprocess.DEVNULL,
                                       stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=args.timeout,check=False)
                    rc,data,err=res.returncode,res.stdout,res.stderr
                except subprocess.TimeoutExpired as exc:
                    rc,data,err=124,exc.stdout or b"",exc.stderr or b""
                ms=round((time.monotonic()-t0)*1000,3)
                state=check_output(rc,data,fmt)
                stats["calls"]+=1
                stats["command_ms"]+=ms
                stats[group+"_ms"]+=ms
                stats[group+"_calls"]+=1
                stats["stdout_bytes"]+=len(data)
                i=stats["calls"]
                stem=f"{i:05}"
                name=stem+(".json" if fmt=="json" else ".txt")
                raw.writestr(name,data)
                raw.writestr(stem+".stderr",err)
                log.writerow([i,group,port,fmt,q,stamp,ms,rc,state,len(data),len(err),digest(data),digest(err),
                              name,stem+".stderr"])
                f.flush()
                if state in ("empty","empty_json"):
                    stats["empty"]+=1
                elif state!="ok":
                    errors.append(f"{i}:{state}")
                if rc in (124,255):
                    raise ConnectionError()
                if group=="Link" and cmd in (BASE,DETAIL) and state=="ok":
                    if fmt=="text":
                        ports.extend(ports_text(data.decode("utf-8","replace"),kind))
                    else:
                        ports.extend(k for k in root_interfaces(data_json(data))
                                     if re.fullmatch(RX[kind],k) and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}",k))
                    ports.sort(key=nat)

            for group,cmd,_fmt,_rendered in fixed_items:
                execute(group,cmd)
            if d["links"] and not ports:
                errors.append("no_target_ports")
            for p in ports:
                for suffix in per_port_suffixes:
                    execute("Link",subcommand(p,suffix),p)
            elapsed_s=round(time.monotonic()-begin,4)
    except Exception as exc:
        conn_aborted=True
        errors.append(type(exc).__name__)
    finally:
        try:
            close_master(ctrl,d["target"])
        except (OSError,subprocess.SubprocessError):
            errors.append("cleanup_error")
        if elapsed_s is None:
            elapsed_s=round(time.monotonic()-begin,4)
    probe_ok,probe_failed,probe_status=_probe_summary(probe_results)
    rec=dict(round=n,phase=phase,id=d["id"],hostname=d["hostname"],type=d["type"],start_utc=started,
             end_utc=utc(),elapsed_s=elapsed_s,ports=len(ports),
             port_sha256=digest("\n".join(ports).encode()),status="error" if errors else "review" if stats["empty"] else "ok",
             errors=" ".join(errors))
    for k in ("calls","Device_calls","Link_calls","command_ms","Device_ms","Link_ms","stdout_bytes","empty"):
        rec[k]=round(stats[k],3)
    rec["probe_calls"]=0
    rec["probe_ms"]=0.0
    rec["probe_bytes"]=0
    rec["probe_elapsed_s"]=0.0
    rec["probe_ok"]=probe_ok
    rec["probe_failed"]=probe_failed
    rec["probe_status"]=probe_status
    rec["probe_results"]=probe_results
    dump(dest/"status.json",dict(rec,interfaces=ports))
    if run_probes and probes and not conn_aborted:
        probe_ctrl=ctrl.with_name(ctrl.name+"-probe")
        try:
            probe_device(d,phase,folder,probe_ctrl,args,stop,rec)
        except InterruptedError:
            pass
    return rec


def run_probe_phase(rows, n, dest, records, args):
    """Execute isolated Phase P (`--probe-batch`) outside primary A/B benchmark `wall_s` and `elapsed_s`."""
    workers = min(len(rows), args.jobs)
    stop = threading.Event()
    started = utc()
    rec_by_id = {r["id"]: r for r in records}
    t_probe0 = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="nv-probe-", dir="/tmp") as s, ThreadPoolExecutor(workers) as pool:
        try:
            ptasks = [
                pool.submit(probe_device, d, "candidate", dest, Path(s) / (d["id"] + "-probe"), args, stop, rec_by_id[d["id"]])
                for d in rows
            ]
            for fut in as_completed(ptasks):
                fut.result()
            probe_wall_s = round(time.monotonic() - t_probe0, 4)
        except BaseException:
            stop.set()
            for task in locals().get("ptasks", []):
                task.cancel()
            raise
    probe_calls = int(sum(int(r.get("probe_calls", 0)) for r in records))
    probe_ms = round(sum(float(r.get("probe_ms", 0.0)) for r in records), 3)
    probe_bytes = int(sum(int(r.get("probe_bytes", 0)) for r in records))
    probe_ok = int(sum(int(r.get("probe_ok", 0)) for r in records))
    probe_failed = int(sum(int(r.get("probe_failed", 0)) for r in records))
    probe_status = "failed" if probe_failed else ("ok" if probe_ok else "none")
    return dict(
        round=n,
        phase="P",
        target_phase="candidate",
        devices=len(rows),
        workers=workers,
        start_utc=started,
        end_utc=utc(),
        probe_wall_s=probe_wall_s,
        probe_calls=probe_calls,
        probe_ms=probe_ms,
        probe_bytes=probe_bytes,
        probe_ok=probe_ok,
        probe_failed=probe_failed,
        probe_status=probe_status,
    )


def _extract_counter_decimals(samples):
    values = []
    if samples is None:
        return values

    def _visit(item):
        if item is None or isinstance(item, bool):
            return
        if isinstance(item, (int, float, Decimal)):
            d = Decimal(str(item))
            if d.is_finite():
                values.append(d)
        elif isinstance(item, str):
            s = item.strip()
            if s:
                try:
                    d = Decimal(s)
                    if d.is_finite():
                        values.append(d)
                except InvalidOperation:
                    pass
        elif isinstance(item, dict):
            for v in item.values():
                _visit(v)
        elif isinstance(item, (list, tuple, set)):
            for v in item:
                _visit(v)

    _visit(samples)
    return values


def evaluate_replaceability(
    *,
    comparable_ports: int = 0,
    platform: str | None = None,
    os_version: str | None = None,
    baseline_platform: str | None = None,
    candidate_platform: str | None = None,
    baseline_os_version: str | None = None,
    candidate_os_version: str | None = None,
    baseline_cohort: tuple[str, str] | None = None,
    candidate_cohort: tuple[str, str] | None = None,
    same_platform_os: bool | None = None,
    probe_rc: int = 0,
    stderr: str | bytes = "",
    missing_positions: int = 0,
    mismatched_positions: int = 0,
    within_tolerance: bool = True,
    max_observed_delta: Decimal | float | int | str = 0,
    tolerance: Decimal | float | int | str = 0,
    counter_samples=None,
    observed_nonzero_counters: int | None = None,
    all_zero_counters: bool | None = None,
) -> dict[str, object]:
    """Evaluate 4-gate NVUE batch replaceability (`R25-24`) & mark `zero_only_sample` conservatively."""
    gate_ports = (
        not isinstance(comparable_ports, bool)
        and isinstance(comparable_ports, int)
        and comparable_ports > 0
    )

    if baseline_cohort is not None or candidate_cohort is not None:
        gate_cohort = (
            isinstance(baseline_cohort, (tuple, list))
            and isinstance(candidate_cohort, (tuple, list))
            and len(baseline_cohort) == 2
            and len(candidate_cohort) == 2
            and bool(str(baseline_cohort[0]).strip())
            and bool(str(baseline_cohort[1]).strip())
            and (str(baseline_cohort[0]).strip(), str(baseline_cohort[1]).strip())
            == (str(candidate_cohort[0]).strip(), str(candidate_cohort[1]).strip())
            and (same_platform_os is not False)
        )
    elif any(x is not None for x in (baseline_platform, candidate_platform, baseline_os_version, candidate_os_version)):
        bp = str(baseline_platform if baseline_platform is not None else (platform or "")).strip()
        cp = str(candidate_platform if candidate_platform is not None else (platform or "")).strip()
        bv = str(baseline_os_version if baseline_os_version is not None else (os_version or "")).strip()
        cv = str(candidate_os_version if candidate_os_version is not None else (os_version or "")).strip()
        gate_cohort = bool(bp and cp and bv and cv) and bp == cp and bv == cv and (same_platform_os is not False)
    elif platform is not None or os_version is not None:
        gate_cohort = (
            bool(str(platform or "").strip())
            and bool(str(os_version or "").strip())
            and (same_platform_os is not False)
        )
    elif same_platform_os is not None:
        gate_cohort = same_platform_os is True
    else:
        gate_cohort = False

    stderr_text = (
        stderr.decode("utf-8", "replace")
        if isinstance(stderr, (bytes, bytearray))
        else str("" if stderr is None else stderr)
    )
    gate_probe = (
        not isinstance(probe_rc, bool)
        and isinstance(probe_rc, int)
        and probe_rc == 0
        and stderr_text == ""
    )

    missing_ok = (
        not isinstance(missing_positions, bool)
        and isinstance(missing_positions, int)
        and missing_positions == 0
    )
    mismatch_ok = (
        not isinstance(mismatched_positions, bool)
        and isinstance(mismatched_positions, int)
        and mismatched_positions == 0
    )
    delta_ok = False
    try:
        d_obs = Decimal(str(max_observed_delta))
        d_tol = Decimal(str(tolerance))
        delta_ok = d_obs.is_finite() and d_tol.is_finite() and d_tol >= 0 and abs(d_obs) <= d_tol
    except InvalidOperation:
        delta_ok = False
    gate_aligned = bool(missing_ok and mismatch_ok and (within_tolerance is True) and delta_ok)

    gates = {
        "comparable_ports": gate_ports,
        "same_platform_os": gate_cohort,
        "clean_probe_rc_and_stderr": gate_probe,
        "zero_missing_and_within_tolerance": gate_aligned,
    }
    failed_gates = [name for name, passed in gates.items() if not passed]
    replaceable = not failed_gates

    if all_zero_counters is not None:
        zero_only = bool(all_zero_counters)
    elif observed_nonzero_counters is not None:
        zero_only = int(observed_nonzero_counters) <= 0
    elif counter_samples is not None:
        nums = _extract_counter_decimals(counter_samples)
        zero_only = not nums or all(v == 0 for v in nums)
    else:
        zero_only = True

    return {
        "replaceable": replaceable,
        "zero_only_sample": zero_only,
        "nonzero_error_alert_verified": bool(replaceable and not zero_only),
        "qualification": (
            "unreplaceable"
            if not replaceable
            else ("replaceable_zero_only_unverified_nonzero_alerts" if zero_only else "replaceable_verified")
        ),
        "gates": gates,
        "failed_gates": failed_gates,
    }


def _check_csv_member_hygiene(member_name: str, raw: bytes) -> int:
    if raw.startswith(b"\x1f\x8b"):
        raise ValueError(f"CSV member {member_name!r} starts with gzip magic 0x1f8b")
    if raw.startswith(b"PK\x03\x04") or raw.startswith(b"PK\x05\x06") or raw.startswith(b"PK\x07\x08"):
        raise ValueError(f"CSV member {member_name!r} starts with ZIP PK magic")
    if raw.startswith(b"ustar") or (len(raw) >= 262 and raw[257:262] == b"ustar"):
        raise ValueError(f"CSV member {member_name!r} is a POSIX ustar tar stream")
    if b"\x00" in raw:
        raise ValueError(f"CSV member {member_name!r} contains binary NUL bytes")
    try:
        text = raw.decode("utf-8-sig", errors="strict")
    except UnicodeDecodeError as exc:
        raise ValueError(f"CSV member {member_name!r} is not valid UTF-8: {exc}") from exc
    if not text.strip():
        raise ValueError(f"CSV member {member_name!r} is empty")
    try:
        rows = list(csv.reader(io.StringIO(text, newline=""), strict=True))
    except csv.Error as exc:
        raise ValueError(f"CSV member {member_name!r} failed strict RFC-4180 parsing: {exc}") from exc
    if not rows or not rows[0] or not any(cell.strip() for cell in rows[0]):
        raise ValueError(f"CSV member {member_name!r} has missing or empty header")
    expected_cols = len(rows[0])
    for rec_idx, row in enumerate(rows[1:], start=2):
        if len(row) != expected_cols:
            raise ValueError(
                f"CSV member {member_name!r} logical record {rec_idx} has {len(row)} columns, expected {expected_cols}"
            )
    dict_rows = list(csv.DictReader(io.StringIO(text, newline="")))
    if len(dict_rows) != len(rows) - 1:
        raise ValueError(f"CSV member {member_name!r} logical record count mismatch")
    return len(rows) - 1


def verify_benchmark_archive_hygiene(work_dir: Path, out_archive: Path) -> dict[str, object]:
    """Verify `out_archive` is outside `work_dir` and all `.csv` members are genuine valid UTF-8 CSVs (`R25-24`)."""
    work_p = Path(work_dir)
    arch_p = Path(out_archive)
    work_abs = Path(os.path.abspath(work_p))
    arch_abs = Path(os.path.abspath(arch_p))
    work_real = work_p.resolve()
    arch_parent_real = arch_p.parent.resolve()
    arch_real = arch_p.resolve() if arch_p.exists() else (arch_parent_real / arch_p.name)

    if (
        arch_abs == work_abs
        or arch_abs.is_relative_to(work_abs)
        or arch_real == work_real
        or arch_real.is_relative_to(work_real)
    ):
        raise ValueError(f"output archive {out_archive} must not reside inside work_dir {work_dir}")
    if arch_p.is_symlink() or not arch_p.is_file():
        raise ValueError(f"output archive {out_archive} is missing or not a regular file")
    if arch_p.stat().st_size <= 0:
        raise ValueError(f"output archive {out_archive} is empty")

    records_by_member: dict[str, int] = {}
    lower_name = arch_p.name.lower()
    if lower_name.endswith(".zip"):
        try:
            with zipfile.ZipFile(arch_p, "r") as zf:
                for info in zf.infolist():
                    parts = [p for p in Path(info.filename).parts if p not in ("", ".")]
                    if not parts or any(p == ".." for p in parts) or info.filename.startswith("/"):
                        raise ValueError(f"unsafe archive member path: {info.filename!r}")
                    if parts[-1] == arch_p.name:
                        raise ValueError(f"archive self-inclusion detected: {info.filename!r}")
                    if not info.is_dir() and info.filename.lower().endswith(".csv"):
                        records_by_member[info.filename] = _check_csv_member_hygiene(
                            info.filename, zf.read(info.filename)
                        )
        except zipfile.BadZipFile as exc:
            raise ValueError(f"corrupt zip archive {arch_p.name}: {exc}") from exc
    else:
        try:
            with tarfile.open(arch_p, mode="r:*") as tf:
                for member in tf.getmembers():
                    parts = [p for p in Path(member.name).parts if p not in ("", ".")]
                    if not parts or any(p == ".." for p in parts) or member.name.startswith("/"):
                        raise ValueError(f"unsafe archive member path: {member.name!r}")
                    if parts[-1] == arch_p.name:
                        raise ValueError(f"archive self-inclusion detected: {member.name!r}")
                    if member.name.lower().endswith(".csv"):
                        if not member.isfile() or member.issym() or member.islnk():
                            raise ValueError(f"CSV member {member.name!r} must be a regular file")
                        extracted = tf.extractfile(member)
                        if extracted is None:
                            raise ValueError(f"CSV member {member.name!r} could not be read")
                        records_by_member[member.name] = _check_csv_member_hygiene(
                            member.name, extracted.read()
                        )
        except (tarfile.TarError, EOFError, OSError) as exc:
            raise ValueError(f"invalid benchmark archive {arch_p.name}: {exc}") from exc

    return {
        "ok": True,
        "archive": str(arch_real),
        "csv_members_checked": len(records_by_member),
        "records_by_member": records_by_member,
    }


def _recompute_phase_probe_totals(meta, records):
    for k in ("probe_calls", "probe_ms", "probe_bytes", "probe_ok", "probe_failed"):
        meta[k] = round(sum(r[k] for r in records), 3)
    for int_k in ("probe_calls", "probe_bytes", "probe_ok", "probe_failed"):
        meta[int_k] = int(meta[int_k])
    meta["probe_status"] = "failed" if meta["probe_failed"] else ("ok" if meta["probe_ok"] else "none")
    meta["total_wall_s"] = round(meta["wall_s"] + meta["probe_wall_s"], 4) if meta["probe_wall_s"] else meta["wall_s"]


def measure_phase(rows,phase,n,run,args,*,defer_probes=False):
    dest=run/f"r{n:02}"/phase
    dest.mkdir(parents=True)
    workers=min(len(rows),args.jobs)
    stop=threading.Event()
    print(f"r{n:02} {phase}，{len(rows)} 台，并发上限 {workers}",flush=True)
    started=utc()
    t0=time.monotonic()
    records=[]
    probe_wall_s=0.0
    with tempfile.TemporaryDirectory(prefix="nv-",dir="/tmp") as s,ThreadPoolExecutor(workers) as pool:
        try:
            tasks=[pool.submit(measure_device,d,phase,n,dest,Path(s)/d["id"],args,stop,run_probes=False) for d in rows]
            for i,fut in enumerate(as_completed(tasks),1):
                r=fut.result()
                records.append(r)
                if i%10==0 or i==len(rows) or r["status"]=="error":
                    print(f"{phase} {i}/{len(rows)} {r['id']} {r['status']} {r['elapsed_s']}s",flush=True)
            wall_s=round(time.monotonic()-t0,4)
        except BaseException:
            stop.set()
            for task in locals().get("tasks",[]):
                task.cancel()
            raise
    if phase=="candidate" and getattr(args,"probe_batch",False) and not defer_probes:
        p_meta=run_probe_phase(rows,n,dest,records,args)
        probe_wall_s=p_meta["probe_wall_s"]
    total_wall_s=round(wall_s+probe_wall_s,4) if probe_wall_s else wall_s
    meta=dict(round=n,phase=phase,devices=len(rows),workers=workers,start_utc=started,end_utc=utc(),
              wall_s=wall_s,probe_wall_s=probe_wall_s,total_wall_s=total_wall_s)
    records.sort(key=lambda r:r["id"])
    for k in ("calls","Device_calls","Link_calls","command_ms","Device_ms","Link_ms","stdout_bytes","empty","probe_calls","probe_ms","probe_bytes","probe_ok","probe_failed"):
        meta[k]=round(sum(r[k] for r in records),3)
    for int_k in ("calls","Device_calls","Link_calls","stdout_bytes","empty","probe_calls","probe_bytes","probe_ok","probe_failed"):
        meta[int_k]=int(meta[int_k])
    meta["probe_status"]="failed" if meta["probe_failed"] else ("ok" if meta["probe_ok"] else "none")
    complete=sorted(r["elapsed_s"] for r in records if r["status"]=="ok")
    meta["ok_devices"]=len(complete)
    meta["device_median_s"]=round(statistics.median(complete),4) if complete else ""
    meta["device_p95_s"]=complete[(95*len(complete)-1)//100] if complete else ""
    meta["errors"]=sum(r["status"]=="error" for r in records)
    meta["review"]=sum(r["status"]=="review" for r in records)
    print(f"{phase} 整批 {meta['wall_s']}s，命令 {meta['calls']} 条，失败 {meta['errors']} 台，空输出待核 {meta['review']} 台",flush=True)
    return meta,records


def _csv_cell(val):
    if isinstance(val,(list,dict)):
        return json.dumps(val,ensure_ascii=False,separators=(",",":"))
    return val


def dict_csv(path,records):
    if records:
        cols=list(records[0])
        write_csv(path,cols,([_csv_cell(r[k]) for k in cols] for r in records))


def run_csv(rows,skipped,args):
    os.umask(0o077)
    args.out.mkdir(parents=True,exist_ok=True)
    run=Path(tempfile.mkdtemp(prefix="benchmark-"+datetime.now().strftime("%Y%m%d-%H%M%S-"),dir=str(args.out))).resolve()
    print("Output",run,flush=True)
    if not args.skip_config:
        print("含 nv config show，原始输出和管理地址请按敏感资料保管。配置查询不等于备份。",flush=True)
    dict_csv(run/"switches.csv",rows)
    dump(run/"settings.json",dict(mode=args.mode,jobs=args.jobs,timeout_s=args.timeout,delay_s=args.delay,
        rounds=args.rounds,skip_config=args.skip_config,
        probe_batch=bool(getattr(args,"probe_batch",False)),
        allow_non_nv_probes=bool(getattr(args,"allow_non_nv_probes",False)),
        skipped=skipped,script_sha256=digest(Path(__file__).read_bytes()),
        input_sha256=args.input_sha256,transport="SSH ControlMaster per device per phase"))
    batches=[]
    probe_phases=[]
    devices=[]
    comparisons=[]
    results=[]
    notes=["# NV 命令采集计时","","两条路线使用相同 SSH 方式，按设备并发、同设备串行。仅对照 NV 命令集，未执行原生产脚本或备份。",
           "wall_s 为整批实际经过时间，包含连接、等待与原始文件写入，不包含后续报表。command_ms 是各条 SSH 命令耗时之和。",
           "空输出、执行失败、端口不一致均需复核。等量端口及命令成功不代表字段等价。","",
           "中位数与 P95（秒）只含成功且非空设备，P95 采用最近秩。两套数据分母不同时请查 comparison.csv。","",
           "|轮|路线|设备|实耗秒|调用数|异常设备|空值待核设备|有效设备|中位数|P95|stdout 字节|",
           "|---|---|---|---|---|---|---|---|---|---|---|"]
    review=False
    for n in range(1,args.rounds+1):
        phases=["legacy","candidate"] if args.mode=="compare" else [args.mode]
        defer_p=bool(len(phases)==2 and getattr(args,"probe_batch",False))
        byphase={}
        byphase_meta={}
        for phase in (phases if n%2 else phases[::-1]):
            meta,records=measure_phase(rows,phase,n,run,args,defer_probes=defer_p)
            batches.append(meta)
            devices.extend(records)
            byphase[phase]=records
            byphase_meta[phase]=meta
            review |= bool(meta["errors"] or meta["review"])
            dict_csv(run/"phases.csv",batches)
            dict_csv(run/"devices.csv",devices)
            notes.append("|{round}|{phase}|{devices}|{wall_s}|{calls}|{errors}|{review}|{ok_devices}|{device_median_s}|{device_p95_s}|{stdout_bytes}|".format(**meta))
        if len(phases)==2:
            matched=0
            for old,new in zip(byphase["legacy"],byphase["candidate"]):
                same=old["id"]==new["id"] and old["port_sha256"]==new["port_sha256"]
                ok=same and old["status"]==new["status"]=="ok"
                matched+=int(ok)
                comparisons.append(dict(round=n,id=old["id"],hostname=old["hostname"],same_ports=same,
                    legacy_status=old["status"],candidate_status=new["status"],legacy_s=old["elapsed_s"],
                    candidate_s=new["elapsed_s"],legacy_calls=old["calls"],candidate_calls=new["calls"],
                    saved_s=round(old["elapsed_s"]-new["elapsed_s"],4) if ok else ""))
            dict_csv(run/"comparison.csv",comparisons)
            seconds={m["phase"]:m["wall_s"] for m in batches if m["round"]==n}
            if matched==len(rows) and seconds["legacy"]:
                delta=100*(1-seconds["candidate"]/seconds["legacy"])
                results.extend(["",f"第 {n} 轮同端口、无异常或空值。候选整批耗时下降 {delta:.2f}%（负值为变慢）。"])
            else:
                results.extend(["",f"第 {n} 轮只有 {matched}/{len(rows)} 台符合计时对照条件，整批不计算提速比例。"])
                review=True
        if defer_p:
            p_meta=run_probe_phase(rows,n,run/f"r{n:02}"/"candidate",byphase["candidate"],args)
            probe_phases.append(p_meta)
            byphase_meta["candidate"]["probe_wall_s"]=p_meta["probe_wall_s"]
            _recompute_phase_probe_totals(byphase_meta["candidate"],byphase["candidate"])
            dict_csv(run/"phases.csv",batches)
            dict_csv(run/"devices.csv",devices)
            dict_csv(run/"probe_phases.csv",probe_phases)
        elif "candidate" in byphase_meta and getattr(args,"probe_batch",False):
            cand_m=byphase_meta["candidate"]
            probe_phases.append(dict(
                round=n,phase="P",target_phase="candidate",devices=cand_m["devices"],
                workers=cand_m["workers"],start_utc=cand_m["start_utc"],end_utc=cand_m["end_utc"],
                probe_wall_s=cand_m["probe_wall_s"],probe_calls=cand_m["probe_calls"],
                probe_ms=cand_m["probe_ms"],probe_bytes=cand_m["probe_bytes"],
                probe_ok=cand_m["probe_ok"],probe_failed=cand_m["probe_failed"],
                probe_status=cand_m["probe_status"],
            ))
            dict_csv(run/"probe_phases.csv",probe_phases)
        (run/"summary.md").write_text("\n".join(notes+results)+"\n",encoding="utf-8")
        dump(run/"report.json",dict(phases=batches,probe_phases=probe_phases,devices=devices,comparisons=comparisons))
    return int(review)



def verification_project():
    root = Path(__file__).resolve().parent.parent
    if str(root) not in sys.path:
        sys.path.insert(0, str(root))
    try:
        from tools.project_pointer import tools_project_directory
        return tools_project_directory(root)
    except (ImportError, OSError, ValueError) as exc:
        raise SystemExit(f"ERROR: {exc}；独立运行请指定设备来源和 --out") from None


def verification_output(args):
    if args.out is not None:
        return args.out.expanduser()
    project = args.inventory_project or verification_project()
    from tools.project_pointer import tools_output_directory
    try:
        return tools_output_directory(Path(__file__).resolve().parent.parent, "99-output-nv-verify",
                                      project=project)
    except (OSError, ValueError) as exc:
        raise SystemExit(f"ERROR: {exc}") from None


def main():
    ap=argparse.ArgumentParser(prog="helper-nv-verify.py",description=__doc__,formatter_class=argparse.RawDescriptionHelpFormatter,allow_abbrev=False)
    for k in TARGETS:
        ap.add_argument("--"+k,metavar="USER@IP")
    ap.add_argument("--targets-from",type=Path,help="仅读取旧 nv_batch.py 中的 TARGETS 字面量，不执行文件")
    ap.add_argument("--all",action="store_true",help="额外执行 sw-link 全口双格式对照，耗时较长")
    ap.add_argument("--skip-config",action="store_true",help="跳过敏感配置并标记非全量")
    ap.add_argument("--dry-run",action="store_true",help="预览命令，逐口部分只显示一个示例")
    ap.add_argument("--csv","--devices-file",type=Path,help="指定设备清单，优先于本地和活动项目的清单")
    ap.add_argument("--mode",choices=("compare","legacy","candidate","verify"),help="CSV 默认 compare。verify 走双格式核对")
    ap.add_argument("--cumulus-user",default="cumulus",help="CSV 中 ETH/SPX 免密用户名")
    ap.add_argument("--nvos-user",default="admin",help="CSV 中 IB/NVL 免密用户名")
    ap.add_argument("--jobs",type=int,metavar="1..32",default=3,
                    help="同时运行的设备上限，默认 3。设为 1 时逐台串行，同台命令始终串行。")
    ap.add_argument("--rounds",type=int,default=1,help="采集轮次数（1..10），默认 1；偶数轮自动反转顺序消除缓存偏置")
    ap.add_argument("--samples",type=int,default=0,help="--all 时限制单口数量，默认 0 为全端口")
    ap.add_argument("--ranges",action="store_true",help="--all 时额外尝试相邻两口范围")
    ap.add_argument("--projection",action="store_true",help="--all 时额外尝试 Cumulus 自定义字段")
    ap.add_argument("--probe-batch",action="store_true",help="额外采集纯 NV 批量替代逐口候选命令（指标与基准分离）")
    ap.add_argument("--allow-non-nv-probes",action="store_true",help="配合 --probe-batch 显式允许附加只读非 NV 诊断探针（ip / ethtool / perfquery），保留原始 stderr 与退出码")
    ap.add_argument("--timeout",type=int,default=90,help="单条远端 SSH 命令超时秒数，默认 90")
    ap.add_argument("--delay",type=float,default=0.15,help="同设备相邻命令间隔秒数（0..60），默认 0.15")
    ap.add_argument("--out",type=Path,help="验证结果与归档输出目录，默认 tools/project-files/99-output-nv-verify。独立使用时请显式指定 --out")
    ap.add_argument("--replay",type=Path,help="离线复核解压后的采集目录，全程不联网")
    ap.add_argument("--http-root",type=Path,help="可选，导入受信任的本地 HTTP 仓库消费函数")
    ap.add_argument("--ber-threshold",help="默认 1.5e-12。旧版回放只支持消费模块内置规则。")
    args=ap.parse_args()
    if not 1<=args.jobs<=32:
        ap.error("--jobs 需要 1..32")
    args.csv_index={}
    args.inventory_project = None
    try:
        threshold=Decimal("1.5e-12" if args.ber_threshold is None else args.ber_threshold)
        if not threshold.is_finite() or not 0<threshold<1:
            raise ValueError()
    except (InvalidOperation,ValueError):
        ap.error("Invalid BER threshold")
    if args.samples<0 or not 1<=args.rounds<=10 or args.timeout<1 or not 0<=args.delay<=60:
        ap.error("Invalid sampling, timeout or delay")
    if not args.all and (args.ranges or args.projection or args.samples):
        ap.error("请同时指定 --all")
    if args.allow_non_nv_probes and not args.probe_batch:
        ap.error("--allow-non-nv-probes 需要配合 --probe-batch 使用")
    if args.replay and args.targets_from:
        ap.error("回放不使用设备参数")
    targets={k:getattr(args,k) for k in TARGETS if getattr(args,k)}
    if args.targets_from:
        if targets:
            ap.error("请单独使用 --targets-from 或命令行设备参数")
        try:
            targets=existing_targets(args.targets_from)
        except (OSError,ValueError,SyntaxError,TypeError):
            ap.error("无法读取 TARGETS 字面量")
    elif not targets:
        targets={k:v for k,v in TARGETS.items() if v}
    if (args.csv or args.mode) and (targets or args.replay or args.targets_from):
        ap.error("--csv / --mode 不与旧目标或回放参数混用")
    if args.targets_from and not targets:
        ap.error("TARGETS 为空")
    if not (args.replay or targets):
        path = args.csv.expanduser() if args.csv else Path("02-devices_config.csv")
        if not args.csv and not path.is_file() and Path("device_config.csv").is_file():
            path = Path("device_config.csv")
        # Preserve the inventory-free command preview for standalone copies only.
        root = Path(__file__).resolve().parent.parent
        if (args.dry_run and args.all and not (path.exists() or args.csv or args.mode)
                and not os.path.lexists(root / "tools/project-files")
                and not os.path.lexists(root / "DAY0-Prepare/activate-project")):
            for k in TARGETS:
                preview(k,args)
            return 0
        if not args.csv and not path.is_file():
            args.inventory_project = verification_project()
            path = args.inventory_project / "02-devices_config.csv"
        try:
            args.input_sha256=digest(path.read_bytes())
            rows,skipped=inventory(path,args.cumulus_user,args.nvos_user)
            if digest(path.read_bytes())!=args.input_sha256:
                raise ValueError("读取时文件发生变化")
        except (ValueError,csv.Error,OSError) as exc:
            ap.error(f"设备清单 {path} 无法使用，{exc}")
        args.mode=args.mode or ("verify" if args.all else "compare")
        print("CSV",path,"选择交换机",len(rows),dict(Counter(d["type"] for d in rows)),
              "跳过",dict(skipped),"模式",args.mode,"并发",min(args.jobs,len(rows)),flush=True)
        if args.mode!="verify":
            if args.http_root or args.ber_threshold or args.samples or args.projection or args.ranges:
                ap.error("消费回放、阈值和采样探测请用 --mode verify")
            if args.dry_run:
                for typ,d in {d["type"]:d for d in rows}.items():
                    for phase in (["legacy","candidate"] if args.mode=="compare" else [args.mode]):
                        fixed_items,per_port_suffixes,probes=csv_phase_plan(d,phase,args)
                        suffix=" -o json" if phase=="candidate" else ""
                        for group,_cmd,_fmt,rendered in fixed_items:
                            print(typ,phase,group,rendered)
                        for tail in per_port_suffixes:
                            print(typ,phase,"Link",subcommand("<each-port>",tail)+suffix)
                        for lbl,pcmd,_pfmt in probes:
                            print(typ,phase,"ProbeBatch",f"[{lbl}] {pcmd}")
                return 0
            args.out = verification_output(args)
            return run_csv(rows,skipped,args)
        args.csv_index={d["id"]:d for d in rows}
        targets={d["id"]:d["target"] for d in rows}
    if not args.replay and args.jobs>1 and len({host_key(t) for t in targets.values()})!=len(targets):
        ap.error("并行模式检测到重复主机，请核对目标或使用 --jobs 1")
    if args.dry_run:
        previewed=set()
        for key in targets or TARGETS:
            entry=args.csv_index.get(key)
            if entry and entry["type"] in previewed:
                continue
            if entry:
                previewed.add(entry["type"])
            options=copy.copy(args)
            if entry and not entry["links"]:
                options.all=options.ranges=options.projection=False
            preview(entry["kind"] if entry else key,options)
        return 0
    if not args.replay:
        if not targets:
            ap.error("请指定 --targets-from nv_batch.py 或 --cumulus / --ib / --nvlink，或填写文件开头的 TARGETS")
        for k,t in targets.items():
            if not re.fullmatch(r"(?:[a-zA-Z0-9_][a-zA-Z0-9_.-]*@)?[a-zA-Z0-9][a-zA-Z0-9_.:-]*",t) or t.split("@")[-1].startswith("192.0.2."):
                ap.error(k+" 需要真实的 user@IP 或 SSH 别名，不能使用示例地址")
        if not args.skip_config:
            print("注意：将采集 nv config show，压缩包与原始配置请按敏感资料保管。",flush=True)
    args.out = verification_output(args)
    os.umask(0o077)
    consumer=load_consumer(args.http_root) if args.http_root else None
    if consumer and "ber_threshold" not in inspect.signature(consumer[0]["build_link_content"]).parameters:
        if args.ber_threshold is not None:
            ap.error("旧版消费函数不支持 --ber-threshold，请使用内置规则或更换 --http-root")
        threshold=None
        print("旧版回放使用消费模块内置 BER 规则。",flush=True)
    args.out.mkdir(parents=True,exist_ok=True)
    run=Path(tempfile.mkdtemp(prefix=("replay-" if args.replay else "capture-")+
          datetime.now().strftime("%Y%m%d-%H%M%S-"),dir=str(args.out))).resolve()
    print("Output",run,flush=True)
    dump(run/"settings.json",dict(
        mode=args.mode or ("replay" if args.replay else "verify"),
        jobs=args.jobs,
        timeout_s=args.timeout,
        delay_s=args.delay,
        rounds=args.rounds,
        all=bool(args.all),
        ranges=bool(args.ranges),
        projection=bool(args.projection),
        skip_config=bool(args.skip_config),
        probe_batch=bool(args.probe_batch),
        allow_non_nv_probes=bool(args.allow_non_nv_probes),
        ber_threshold=str(threshold) if threshold is not None else None,
        script_sha256=digest(Path(__file__).read_bytes()),
        input_sha256=getattr(args,"input_sha256",None),
    ))
    pairs=[]
    status=None
    if args.replay:
        sf=args.replay/"capture-status.json"
        if sf.is_file():
            status=json.loads(sf.read_text(encoding="utf-8"))
            dump(run/"capture-status.json",status)
        roots=sorted(args.replay.glob("d[0-9]*")) if status and status.get("csv") else [args.replay]
        for root in roots:
            if root!=args.replay and not re.fullmatch(r"d[0-9]+",root.name):
                continue
            for kind in TARGETS:
                for base in sorted((root/kind).glob("r[0-9][0-9]")):
                    if (base/"commands.csv").is_file():
                        pairs.append((base,run/base.relative_to(args.replay)/"analysis"))
        if not pairs:
            ap.error("请选择含有平台子目录的 capture-* 解压目录")
    else:
        if args.csv_index:
            dict_csv(run/"switches.csv",list(args.csv_index.values()))
        status=parallel_capture(targets,run,args)
        for dev in status["devices"]:
            for n in range(1,dev["rounds_recorded"]+1):
                base=(run/dev["key"] if status.get("csv") else run)/dev["kind"]/f"r{n:02d}"
                pairs.append((base,base/"analysis"))
    report=[]
    timing=[]
    coverage=[]
    lines=["# NVUE 全量验证结果","","命令成对采集成功不代表所有字段一致。详细值请核对 info-checks.csv 和原始输出。",
           "","| 平台 | 轮 | 成对执行 / 应有 | 失败 | 缺失 | 跳过 | 已核对字段一致的命令 | 有差异 | 需复核 |",
           "|---|---:|---:|---:|---:|---:|---:|---:|---:|"]
    incomplete=False
    notices=[]
    if status is not None:
        present={(base.parent.parent.name if status.get("csv") else base.parent.name,base.name) for base,_ in pairs}
        notices.extend(["","## 采集调度","",
            f"并行上限 {status['workers']} 台，采集阶段共 {status['elapsed_seconds']} 秒。调度完成仅表示执行流程结束，字段验收见上表。",""])
        for dev in status["devices"]:
            k=dev["key"] if status.get("csv") else dev["kind"]
            completed=dev["complete"] and all((k,f"r{n:02d}") in present for n in range(1,status["rounds_requested"]+1))
            incomplete |= not completed
            state="结束" if completed else "中断或不完整"
            notices.append(f"- {k} {state}，记录 {dev['rounds_recorded']} 轮，用时 {dev['elapsed_seconds']} 秒")
    for base,out in pairs:
        try:
            scope=json.loads((base/"scope.json").read_text())
            k,n=scope["kind"],scope["round"]
            if k!=base.parent.name or k not in TARGETS or base.name!=f"r{n:02d}":
                raise ValueError("scope mismatch")
            key=base.parent.parent.name if status and status.get("csv") else k
            rec=read_csv(base/"commands.csv")
            for r in rec:
                timing.append([key,n]+[r[q] for q in ORDER])
            links=scope.get("with_links",any(r["role"]=="single" for r in rec))
            out.mkdir(exist_ok=False,parents=True)
            info,table=validate_info(base,out,scope,consumer)
            if key!=k:
                table=[[key]+list(row[1:]) for row in table]
            coverage.extend(table)
            lines.append("| {} | {} | {} / {} | {} | {} | {} | {} | {} | {} |".format(key,n,
                *(info[x] for x in ("pairs_complete","required","failed","missing","skipped","verified","changed","other"))))
            print(k,n,"sw-info",info["pairs_complete"],"/",info["required"],"pairs",flush=True)
            review=not info["collection_complete"] or info["verified"]!=info["required"] or info.get("consumer_review")
            result={"kind":k,"round":n,"assessment":"review_required" if review else "checked_fields_equal"}
            if links:
                result=analyze(base,out)
                if consumer:
                    diff_data=consume(consumer,out,k,threshold)
                    result["consumer"]=diff_data
                    expected=len(result["sample_ports"])
                    if not expected or not all(diff_data[r]["accepted"]==expected for r in ("text","single","batch")) or not all(
                            all(diff_data[r+"_vs_text"].values()) for r in ("single","batch")):
                        result["assessment"]="review_required"
                incomplete |= result["assessment"]!="candidate_only" or bool(result["failed_or_empty"])
            incomplete |= bool(review or scope.get("aborted"))
            result["device_id"]=key
            result["info"]=info
            dump(out/"summary.json",result)
            report.append(result)
        except Exception as exc:
            incomplete=True
            print(base,"analysis error",type(exc).__name__,file=sys.stderr)
            lines.append(f"| {base.parent.name} | {base.name} | {type(exc).__name__} | — | — | — | — | — | — |")
            report.append({"device":base.parent.name,"round":base.name,"analysis_error":type(exc).__name__})
    lines.extend(notices)
    lines.extend(["","## 结果边界","","未映射、空输出、无法解码、缺失命令或仅比较行键均需人工复核。"
        "配置与光模块 YAML 深度比较使用本机可选 PyYAML。结构一致仅指已经核对的字段。"
        "默认仅运行只读 nv 命令（非 NV 诊断探针须显式传入 --probe-batch --allow-non-nv-probes），不生成可直接发布的生产快照。",""])
    if any("candidate_commands" in x for x in report):
        lines.extend(["## 链路对照",""])
        for x in report:
            if "candidate_commands" in x:
                lines.append("- {} 第 {} 轮，抽查 {} / {} 口，批量缺 {} 项，链路结论 {}。".format(
                    x.get("device_id",x["kind"]),x["round"],len(x["sample_ports"]),x["expected_ports"],x["missing_port_fields"],x["assessment"]))
                if "hybrid" in x:
                    h=x["hybrid"]
                    matched=h["comparison"].get("equal",0)
                    blank=h["comparison"].get("empty_both",0)
                    total=sum(h["comparison"].values())
                    lines.append(f"  - 单口 QoS 补入 {h['supplemented']} 项，{matched}/{total} 项值相同，另有 {blank} 项双方均空。纯批量结论保持独立。")
    (run/"summary.md").write_text("\n".join(lines)+"\n",encoding="utf-8")
    dump(run/"report.json",report)
    write_csv(run/"timing.csv",["kind","round"]+ORDER,timing)
    write_csv(run/"info-coverage.csv",INFO_HEADERS,coverage)
    archive=run.with_name(run.name+".tar.gz")
    with tarfile.open(archive,"x:gz",compresslevel=4) as tf:
        tf.add(run,arcname=run.name)
    verify_benchmark_archive_hygiene(run,archive)
    print("Archive",archive)
    print("存在待复核项，证据已保存。" if incomplete else "已核对的字段一致。请另核验未比较字段。")
    return 1 if incomplete else 0


if __name__=="__main__":
    sys.exit(main())

