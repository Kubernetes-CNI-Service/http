#!/usr/bin/env python3
"""Shared, dependency-free inventory classification rules."""

from __future__ import annotations

from dataclasses import dataclass
import fnmatch
from pathlib import Path
from typing import Optional, Union


def unknown_inventory_comments(names, csv_types):
    """Offer a rule to the operator, never to the matcher. Only 01 grants a type."""
    sections = {"ib": "IB-SW", "nvl": "NVL-SW", "eth": "Eth-SW",
                "eth_spx": "Eth-SW", "spx": "Eth-SW", "spx_leaf": "Eth-SW", "spx_spine": "Eth-SW", "air": "Eth-SW", "server_ufm": "ufm"}
    rows = []
    for host in sorted(set(names)):
        key = host.casefold().rstrip(".")
        short = key.split(".")[0]
        types = csv_types.get(key, csv_types.get(short, set()))
        kind = next(iter(types)) if len(types) == 1 else None
        section = sections.get(kind)
        if types:
            advice = "CSV type=" + ", ".join(ascii(t) for t in sorted(types))
            advice += f"；建议 [{section}]" if section else "；请核对类型再选节"
        else:
            advice = "仅 P2P；请在 [SMC-B300]、[Gigabyte-B300]、[GB300-GPU] 等服务器节中选择"
        # The real resolver matches only the first DNS label (I-007). Group a
        # meaningful fixed stem plus a narrow digit suffix, not "*.domain.*".
        stem = short.rstrip("0123456789")
        group = (stem, len(short) - len(stem))
        rows.append((host, short, advice, group))
    groups = {}
    for _, short, advice, group in rows:
        groups.setdefault(group, {}).setdefault(advice, set()).add(short)
    result = []
    for host, short, advice, group in rows:
        stem, digits = group
        if (digits and len(stem) >= 4 and all(c.isascii() and (c.isalnum() or c == "-") for c in stem)
                and len(groups[group]) == 1 and len(groups[group][advice]) >= 2):
            # A rule ending in ']' is reserved section syntax in the 01 reader.
            pattern = stem + "?" * digits
        else:
            pattern = short if short and all(c.isalnum() or c in "-_" for c in short) else None
        spelling = f"待确认写法 {ascii(pattern)}" if pattern else "请人工确认 01 可接受的名称"
        result.append(f"# P2P 未归类 {ascii(host)}：{advice}；{spelling}")
    return result


@dataclass(frozen=True)
class InventorySection:
    """One ordered inventory section and its ordered glob patterns."""

    name: str
    patterns: tuple[str, ...]


def load_inventory_sections(path: Union[Path, str]) -> tuple[InventorySection, ...]:
    """Parse inventory rules while preserving section-first precedence."""
    ordered: list[tuple[str, list[str]]] = []
    seen_sections: set[str] = set()
    current: Optional[list[str]] = None
    in_metadata = False
    for line_number, raw_line in enumerate(
        Path(path).read_text(encoding="utf-8-sig").splitlines(), 1,
    ):
        line = raw_line.strip()
        if not line:
            current = None
            in_metadata = False
            continue
        if line.startswith("#"):
            continue
        if line.startswith("[[") and line.endswith("]]" ):
            if len(line) <= 4 or not line[2:-2].strip():
                raise ValueError(f"invalid inventory metadata header at line {line_number}")
            current = None
            in_metadata = True
            continue
        if line.startswith("[") and line.endswith("]"):
            if in_metadata:
                continue
            name = line[1:-1].strip()
            if not name or "[" in name or "]" in name:
                raise ValueError(f"invalid inventory section at line {line_number}")
            key = name.casefold()
            if key in seen_sections:
                raise ValueError(
                    f"duplicate inventory section {name!r} at line {line_number}"
                )
            seen_sections.add(key)
            patterns: list[str] = []
            ordered.append((name, patterns))
            current = patterns
            continue
        if line.startswith("[") or line.endswith("]"):
            raise ValueError(f"malformed inventory header at line {line_number}")
        if in_metadata:
            continue
        if current is None:
            raise ValueError(f"orphan inventory pattern at line {line_number}")
        current.append(line)
    return tuple(InventorySection(name, tuple(patterns)) for name, patterns in ordered)


def legacy_inventory(
    sections: tuple[InventorySection, ...],
) -> tuple[dict[str, list[str]], list[str]]:
    """Return the historical ``patterns, order`` representation."""
    return (
        {section.name: list(section.patterns) for section in sections},
        [section.name for section in sections],
    )


def load_inventory(path: Union[Path, str]) -> tuple[dict[str, list[str]], list[str]]:
    """Load inventory in the historical representation."""
    return legacy_inventory(load_inventory_sections(path))


def sections_from_legacy(
    patterns: dict[str, list[str]], order: list[str],
) -> tuple[InventorySection, ...]:
    """Adapt historical caller-owned structures without changing precedence."""
    return tuple(
        InventorySection(name, tuple(patterns.get(name, ())))
        for name in order
    )


def resolve_inventory_device_type(
    name: str,
    sections_or_patterns: Union[tuple[InventorySection, ...], dict[str, list[str]]],
    order: Optional[list[str]] = None,
) -> str:
    """Return the first matching section; never apply longest-pattern wins."""
    sections = (
        sections_from_legacy(sections_or_patterns, order or [])
        if isinstance(sections_or_patterns, dict)
        else sections_or_patterns
    )
    # I-007 rule 8 (N6): the globs see the short name only. This is M4's short_key (tools/device_identity.py)
    # written out, because this module stays standard library only (test_topology_consistency pins its imports).
    candidate = name.strip().rstrip(".").split(".", 1)[0].casefold()
    for section in sections:
        if any(
            fnmatch.fnmatchcase(candidate, pattern.casefold())
            for pattern in section.patterns
        ):
            return section.name
    return "unknown"
