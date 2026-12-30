#!/usr/bin/env python3
"""Convert LLDP-style Graphviz DOT links into an interactive HTML topology."""

from __future__ import annotations

import argparse
import html
import hashlib
import subprocess
import json
import math
import os
import re
import shutil
import sys
import tempfile
from collections import defaultdict
from pathlib import Path

TEMPLATES_DIR = Path(__file__).resolve().parents[1] / "templates"
TOPOLOGY_TEMPLATE_NAME = "topology_viewer.html"
_TOPOLOGY_PLACEHOLDER_RE = re.compile(r"\{\{TOPOLOGY_TITLE\}\}|__TOPOLOGY_GRAPH_PAYLOAD__")


EDGE_RE = re.compile(
    r'"((?:\\.|[^"\\])*)"\s*:\s*"((?:\\.|[^"\\])*)"\s*'
    r'--\s*'
    r'"((?:\\.|[^"\\])*)"\s*:\s*"((?:\\.|[^"\\])*)"',
    re.MULTILINE,
)
_TOKEN_OR_COMMENT_RE = re.compile(r'"(?:\\.|[^"\\])*"|/\*[\s\S]*?\*/|//[^\r\n]*|#[^\r\n]*')
_MGMT_NIC_PORTS = frozenset({"eth0", "eth1", "mgmt"})
PORT_NUMBER_RE = re.compile(r"^(.*?)(\d+)$")


def _strip_dot_comments(text: str) -> str:
    """Strip /* ... */, // ..., and # ... comments only outside double-quoted string literals."""
    def _replace(match: re.Match[str]) -> str:
        token = match.group(0)
        return token if token.startswith('"') else ("\n" * token.count("\n"))

    return _TOKEN_OR_COMMENT_RE.sub(_replace, text)


def dot_unescape(value: str) -> str:
    """Decode the small set of escapes normally used in quoted DOT IDs."""
    return value.replace('\\"', '"').replace('\\\\', '\\')


def natural_key(value: str) -> list[tuple[int, object]]:
    return [(0, int(part)) if part.isdigit() else (1, part.casefold())
            for part in re.split(r"(\d+)", value)]


def simplify_ports(ports: list[str]) -> str:
    """Collapse consecutive numeric ports, e.g. swp1,swp2,swp3 -> swp1-3."""
    unique = sorted(set(ports), key=natural_key)
    grouped: dict[str, list[int]] = defaultdict(list)
    literal: list[str] = []
    for port in unique:
        match = PORT_NUMBER_RE.match(port)
        if match:
            grouped[match.group(1)].append(int(match.group(2)))
        else:
            literal.append(port)

    result: list[str] = []
    for prefix in sorted(grouped, key=natural_key):
        numbers = sorted(set(grouped[prefix]))
        start = previous = numbers[0]
        for number in numbers[1:] + [None]:
            if number is not None and number == previous + 1:
                previous = number
                continue
            if start == previous:
                result.append(f"{prefix}{start}")
            else:
                result.append(f"{prefix}{start}-{previous}")
            if number is not None:
                start = previous = number
    result.extend(literal)
    return ", ".join(sorted(result, key=natural_key))


def parse_dot(path: Path) -> tuple[list[dict[str, object]], list[dict[str, object]]]:
    text = path.read_text(encoding="utf-8-sig")
    clean = _strip_dot_comments(text)

    raw_links: list[tuple[str, str, str, str]] = []
    for match in EDGE_RE.finditer(clean):
        raw_links.append(tuple(dot_unescape(item) for item in match.groups()))
    if not raw_links:
        raise ValueError("no LLDP-style links were found (expected \"device\":\"port\" -- \"device\":\"port\")")

    devices: set[str] = set()
    aggregated: dict[tuple[str, str, str], dict[str, object]] = {}
    for device_a, port_a, device_b, port_b in raw_links:
        if not device_a or not device_b or not port_a or not port_b:
            continue
        devices.update((device_a, device_b))
        if natural_key(device_a) <= natural_key(device_b):
            left, right, left_port, right_port = device_a, device_b, port_a, port_b
        else:
            left, right, left_port, right_port = device_b, device_a, port_b, port_a
        is_eth0 = left_port.casefold() in _MGMT_NIC_PORTS or right_port.casefold() in _MGMT_NIC_PORTS
        is_bmc = "bmc" in left_port.casefold() or "bmc" in right_port.casefold()
        link_kind = "eth0" if is_eth0 else "bmc" if is_bmc else "data"
        key = (left, right, link_kind)
        edge = aggregated.setdefault(key, {
            "source": left,
            "target": right,
            "is_eth0": is_eth0,
            "is_bmc": is_bmc,
            "is_management": is_eth0 or is_bmc,
            "source_ports": [],
            "target_ports": [],
        })
        edge["source_ports"].append(left_port)
        edge["target_ports"].append(right_port)

    nodes = [{"id": device, "label": device} for device in sorted(devices, key=natural_key)]
    edges: list[dict[str, object]] = []
    for index, edge in enumerate(aggregated.values(), 1):
        source_ports = edge.pop("source_ports")
        target_ports = edge.pop("target_ports")
        edge.update({
            "id": f"link-{index}",
            "count": len(source_ports),
            "source_label": simplify_ports(source_ports),
            "target_label": simplify_ports(target_ports),
            "links": [
                {"source_port": source_port, "target_port": target_port}
                for source_port, target_port in zip(source_ports, target_ports)
            ],
        })
        edges.append(edge)
    return nodes, edges


def parse_network_terms(value: str) -> tuple[str, ...]:
    terms = tuple(dict.fromkeys(term.strip().casefold() for term in value.split(",") if term.strip()))
    if not terms:
        raise argparse.ArgumentTypeError("provide at least one comma-separated network name")
    return terms


def filter_topology(
    nodes: list[dict[str, object]],
    edges: list[dict[str, object]],
    include: tuple[str, ...],
    exclude: tuple[str, ...],
) -> tuple[list[dict[str, object]], list[dict[str, object]]]:
    def matches(device: object, terms: tuple[str, ...]) -> bool:
        name = str(device).casefold()
        return any(term in name for term in terms)

    filtered = []
    for edge in edges:
        endpoints = (edge["source"], edge["target"])
        if include and not any(matches(device, include) for device in endpoints):
            continue
        if exclude and any(matches(device, exclude) for device in endpoints):
            continue
        filtered.append(edge)
    if not filtered:
        raise ValueError("network filters removed every connection")
    used = {str(edge[key]) for edge in filtered for key in ("source", "target")}
    return [node for node in nodes if str(node["id"]) in used], filtered


def _load_topology_template() -> str:
    """Load the static topology viewer HTML template strictly from monitor/templates/."""
    template_dir = Path(__file__).resolve().parents[1] / "templates"
    if not template_dir.is_dir():
        raise FileNotFoundError(f"monitor templates directory is missing: {template_dir}")
    template_path = template_dir / TOPOLOGY_TEMPLATE_NAME
    if not template_path.is_file():
        raise FileNotFoundError(f"topology template file is missing: {template_path}")
    text = template_path.read_text(encoding="utf-8")
    if not text.strip():
        raise ValueError(f"topology template is empty: {template_path}")
    return text


def build_html(dot_path: Path, nodes: list[dict[str, object]], edges: list[dict[str, object]]) -> str:
    payload = json.dumps({"nodes": nodes, "edges": edges}, ensure_ascii=False).replace("</", "<\\/")
    title = html.escape(dot_path.stem)
    template = _load_topology_template()
    replacements = {
        "{{TOPOLOGY_TITLE}}": title,
        "__TOPOLOGY_GRAPH_PAYLOAD__": payload,
    }
    return _TOPOLOGY_PLACEHOLDER_RE.sub(lambda match: replacements[match.group(0)], template)


# Run the same layout and SVG drawing code as the interactive viewer.  The
# graph is untrusted data passed on stdin, never part of the Node program.
_SVG_DOM = """
const innerWidth=1600,innerHeight=900,window={},location={search:'',pathname:''};
const entities={'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'};
const escapeXML=v=>String(v).replace(/[&<>"]/g,c=>entities[c]);
class Shape {
  constructor(tag){this.tag=tag;this.attrs={};this.style={};this.children=[];this.textContent='';}
  setAttribute(k,v){this.attrs[k]=v;}
  getAttribute(k){return this.attrs[k];}
  addEventListener(){}
  append(...children){this.children.push(...children);}
  appendChild(c){this.append(c);}
  replaceChildren(...children){this.children=children;this.textContent='';}
  toString(){
    if(this.style.fontSize)this.attrs['font-size']=this.style.fontSize;
    const attrs=Object.entries(this.attrs).map(([key,val])=>' '+key+'="'+escapeXML(val)+'"').join('');
    return '<'+this.tag+attrs+'>'+escapeXML(this.textContent)+this.children.join('')+'</'+this.tag+'>';
  }
}
const ids=new Map();
const document={createElementNS:(_,tag)=>new Shape(tag),getElementById(id){
  if(!ids.has(id))ids.set(id,new Shape('g'));
  return ids.get(id);
}};
"""
_SVG_RESULT = """
initialPositions(); draw();
const {zoneGeometry,zoneGuides,zoneSlots,...common}=layout;
const plan={
  layout:common,geometry:[...zoneGeometry],
  guides:[...zoneGuides].map(([zone,{bases,split}])=>[zone,{bases,split}]),
  positions:graph.nodes.map(({x,y,role,zones,zone})=>({x,y,role,zones,zone})),
  groups:serverGroups.map(({id,label,members,zones,bounds})=>({id,label,members:members.map(m=>m.id),zones,bounds}))
};
const layers={};
for(const id of ['guides','serverGroups','links','portLabels','nodes'])layers[id]=ids.get(id).children.join('');
process.stdout.write(JSON.stringify({plan,layers}));
"""


def _node_runtime() -> str:
    candidates = ["node", "/usr/local/bin/node", "/usr/bin/node"]
    if sys.platform == "darwin":
        candidates.extend(("/opt/homebrew/bin/node", "/Applications/Codex.app/Contents/Resources/node",
                           "/Applications/Grok Build.app/Contents/Resources/app/resources/helpers/node",
                           "/Applications/Cursor.app/Contents/Resources/app/resources/helpers/node"))
    for candidate in candidates:
        if executable := shutil.which(candidate):
            return executable
    raise ValueError("Ethernet SVG rendering requires Node.js. Install nodejs or add node to PATH.")


def _render_svg(document: str, graph: dict) -> tuple[str, str]:
    template = _load_topology_template()
    js = template.split("<script>",1)[1].split("</script>",1)[0]
    js = js.split("svg.addEventListener('pointermove'",1)[0]
    restore = template[template.index("function restoreFocus()"):template.index("function clearSelection()")]
    program = _SVG_DOM + js.replace("__TOPOLOGY_GRAPH_PAYLOAD__", "JSON.parse(require('fs').readFileSync(0,'utf8'))") + restore + _SVG_RESULT
    result = subprocess.run([_node_runtime(), "-e", program],input=json.dumps(graph),text=True,
                            capture_output=True, timeout=120, check=False)
    if result.returncode:
        raise ValueError(f"SVG renderer failed: {result.stderr[-500:]}")
    rendered = json.loads(result.stdout)
    before, _, body = document.partition('<svg id="canvas"')
    block, _, after = body.partition('</svg>')
    svg = '<svg id="canvas"' + block + '</svg>'
    for layer, content in rendered["layers"].items():
        svg = svg.replace(f'<g id="{layer}"></g>',f'<g id="{layer}">{content}</g>')
    plan = json.dumps(rendered["plan"],separators=(",",":")).replace("<","\\u003c")
    after = after.replace("const publishedPlan=null;", "const publishedPlan="+plan+";")
    style = template.partition("<style>")[2].partition("</style>")[0]
    layout = rendered["plan"]["layout"]
    standalone = svg.replace('id="canvas"', f'id="canvas" viewBox="0 0 {layout["totalWidth"]} {layout["totalHeight"]}"')
    standalone = standalone.replace('<g id="viewport">', '<style><![CDATA['+style+']]></style><g id="viewport">')
    return before+svg+after, standalone


def publish_diagram(dot: Path, *, ethernet: bool) -> tuple[Path, str, bool]:
    """Use stable public filenames while preserving the original display name."""
    fingerprint = hashlib.sha256(str(dot.resolve()).encode()+dot.read_bytes()+_load_topology_template().encode()).hexdigest()
    target = dot.with_name("ethernet-lldpq.html" if ethernet else "topology-air.html")
    svg_path = target.with_suffix(".svg")
    marker = f"<!-- monitor diagram {fingerprint} -->"
    if target.is_file() and (not ethernet or svg_path.is_file()):
        with target.open("rb") as f:
            if marker.encode() in f.read(512):
                return target, fingerprint, False
    nodes, edges = parse_dot(dot)
    document = build_html(dot, nodes, edges)
    if ethernet:
        document, svg = _render_svg(document, {"nodes":nodes, "edges":edges})
        _atomic_document(svg_path, svg)
    document = document.replace("<head>", "<head>"+marker,1)
    if dot.with_suffix(".html") != target:
        _atomic_document(dot.with_suffix(".html"), document)
    _atomic_document(target, document)
    return target, fingerprint, True


def convert(
    path: Path,
    include: tuple[str, ...] = (),
    exclude: tuple[str, ...] = (),
    output: Path | None = None,
) -> Path:
    nodes, edges = parse_dot(path)
    nodes, edges = filter_topology(nodes, edges, include, exclude)
    if output is None:
        suffixes: list[str] = []
        if include:
            suffixes.append("include-" + "-".join(re.sub(r"[^a-zA-Z0-9_-]+", "-", term).strip("-") for term in include))
        if exclude:
            suffixes.append("exclude-" + "-".join(re.sub(r"[^a-zA-Z0-9_-]+", "-", term).strip("-") for term in exclude))
        output = path.with_name(path.stem + ("--" + "--".join(suffixes) if suffixes else "") + ".html")
    output.parent.mkdir(parents=True, exist_ok=True)
    document = build_html(path, nodes, edges)
    _atomic_document(output, document)
    physical = sum(int(edge["count"]) for edge in edges)
    print(f"Created: {output} ({len(nodes)} devices, {len(edges)} device links, {physical} physical links)")
    return output


def _atomic_document(output: Path, document: str) -> None:
    temporary_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=output.parent,
            prefix=f".{output.name}.",
            suffix=".tmp",
            delete=False,
        ) as temporary:
            temporary.write(document)
            temporary_path = Path(temporary.name)
        temporary_path.chmod(0o644)
        temporary_path.replace(output)
    finally:
        if temporary_path is not None and temporary_path.exists():
            temporary_path.unlink()


def find_inputs(value: Path) -> list[Path]:
    if value.is_file():
        if value.suffix.casefold() != ".dot":
            raise ValueError(f"input file is not a .dot file: {value}")
        return [value]
    if not value.is_dir():
        raise ValueError(f"input path does not exist: {value}")
    matches = sorted(
        set(value.glob("*-lldpq.dot")),
        key=lambda path: natural_key(path.name),
    )
    if not matches:
        raise ValueError(f"no *-lldpq.dot files found in directory: {value}")
    return matches


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Convert LLDP-style DOT links to draggable standalone HTML topology files.",
        allow_abbrev=False,
    )
    source = parser.add_mutually_exclusive_group()
    source.add_argument("-f", "--dot-file", type=Path, help="convert one specified .dot file")
    source.add_argument(
        "-d", "--directory", type=Path,
        help="convert every *-lldpq.dot file directly inside this directory",
    )
    parser.add_argument(
        "--network-list", type=parse_network_terms, default=(), metavar="NAME[,NAME...]",
        help="keep links where either device name contains one of these values",
    )
    parser.add_argument(
        "--network-exclude", type=parse_network_terms, default=(), metavar="NAME[,NAME...]",
        help="remove links where either device name contains one of these values",
    )
    parser.add_argument(
        "-o", "--output", type=Path,
        help="output HTML path (only valid when exactly one DOT file is selected)",
    )
    parser.add_argument(
        "input", nargs="?", type=Path,
        help="legacy form: a .dot file or a directory containing *-lldpq.dot",
    )
    args = parser.parse_args()
    try:
        named_input = args.dot_file or args.directory
        if named_input is not None and args.input is not None:
            parser.error("do not combine the positional input with --dot-file or --directory")
        selected = named_input or args.input
        if selected is None:
            parser.error("specify --dot-file FILE, --directory DIR, or a positional input path")
        selected = selected.expanduser().resolve()
        if args.dot_file is not None and not selected.is_file():
            raise ValueError(f"--dot-file is not a file: {selected}")
        if args.directory is not None and not selected.is_dir():
            raise ValueError(f"--directory is not a directory: {selected}")
        inputs = find_inputs(selected)
        if args.output is not None and len(inputs) != 1:
            raise ValueError("--output requires exactly one input DOT file")
        output = args.output.expanduser().resolve() if args.output is not None else None
        for path in inputs:
            convert(path, args.network_list, args.network_exclude, output)
    except (OSError, UnicodeError, ValueError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
