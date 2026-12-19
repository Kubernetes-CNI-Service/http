"""Site boundaries, group contracts and structured diagnostics."""
import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")


def safe_name(value, kind="name"):
    if not isinstance(value, str) or not SAFE_NAME.fullmatch(value) or value in {".", ".."}:
        raise ValueError(f"Unsafe {kind}: {value!r}")
    return value


def dump_yaml(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(data, allow_unicode=True, sort_keys=False, width=120), encoding="utf-8")


@dataclass
class Report:
    site: str
    issues: list = field(default_factory=list)
    counts: dict = field(default_factory=dict)

    def add(self, severity, code, message, device="@site", sheet=None, row=None, column=None):
        issue = dict(site=self.site, device=str(device), severity=severity,
                     code=code, message=str(message), sheet=sheet, row=row)
        if column:
            issue["field"] = column
        self.issues.append(issue)

    def error(self, code, message, device="@site", sheet=None, row=None, column=None):
        self.add("error", code, message, device, sheet, row, column)

    def warning(self, code, message, device="@site", sheet=None, row=None):
        self.add("warning", code, message, device, sheet, row)

    @property
    def ok(self):
        return not any(i["severity"] == "error" for i in self.issues)

    def require_ok(self):
        if not self.ok:
            raise ValidationFailure(self)

    def as_dict(self):
        return {"site": self.site, "ok": self.ok, "counts": self.counts,
                "issues": sorted(self.issues, key=lambda i: (i["device"], i["severity"], i["code"], i["row"] or 0))}


class ValidationFailure(ValueError):
    def __init__(self, report):
        self.report = report
        super().__init__(f"{report.site}: validation failed ({sum(i['severity'] == 'error' for i in report.issues)} errors)")


@dataclass(frozen=True)
class Site:
    """A compiler input snapshot prepared by SPX in its job directory."""
    root: Path
    name: str

    @property
    def cluster_file(self):
        return self.root / "input/cluster.yaml"

    @property
    def config(self):
        return yaml.safe_load(self.cluster_file.read_text(encoding="utf-8"))

    @property
    def workbook(self):
        return self.root / "input/Inventory Input.xlsx"

    @property
    def contract(self):
        return self.root / "input/inventory.ini"


class Groups:
    """Input INI contains only group sections and children, never host membership."""
    def __init__(self, path):
        self.children = {"all": []}
        section = None
        child_section = False
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            line = line.strip()
            if not line or line.startswith(("#", ";")):
                continue
            match = re.fullmatch(r"\[([A-Za-z0-9_][A-Za-z0-9_.-]*)(:children)?\]", line)
            if match:
                section, suffix = match.groups()
                self.children.setdefault(section, [])
                child_section = bool(suffix)
            elif section and child_section:
                safe_name(line, "child group")
                self.children[section].append(line)
            else:
                raise ValueError(f"inventory.ini:{number}: only group names and :children are allowed")
        for group, children in self.children.items():
            for child in children:
                if child not in self.children:
                    raise ValueError(f"Group {group}: undefined child {child}")
        for group in self.children:
            self._descendants(group, set())

    def _descendants(self, group, visiting):
        if group in visiting:
            raise ValueError(f"Group cycle involving {group}")
        result = {group}
        for child in self.children[group]:
            result |= self._descendants(child, visiting | {group})
        return result

    def for_group(self, group):
        if group not in self.children:
            raise ValueError(f"Unknown Group {group!r}")
        ancestors = [g for g in self.children if g != "all" and group in self._descendants(g, set())]
        def depth(g):
            parents = [p for p, kids in self.children.items() if g in kids and p != "all"]
            return 1 + max((depth(p) for p in parents), default=0)
        return ["all"] + sorted(ancestors, key=lambda g: (depth(g), g))

    def render(self, devices):
        lines = ["# GENERATED. Edit the site's Inventory Input.xlsx, never this file."]
        for group in sorted(set(self.children) - {"all"}):
            lines.extend(["", f"[{group}]"])
            if group == "local":
                lines.append("localhost ansible_connection=local")
            lines.extend(row["Hostname"] for row in devices if row["Group"] == group)
            if self.children[group]:
                lines.extend(["", f"[{group}:children]", *self.children[group]])
        lines.extend(["", "[all:vars]", "ansible_connection=local", ""])
        return "\n".join(lines)
