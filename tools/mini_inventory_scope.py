"""Which committed projects the Monitor and HTML readers bind to their mini inventory.

v3.1.8 MON_MINI MM-0 (a) (guide :199; plan principle 8): only a committed parent that declares a
derived CSV (generated_inputs) is a mini selection and is read through
project_contract.release_inventory_for_csv. A mini authority that is missing, damaged or changed
raises instead of falling back to the full CSV. Every ordinary committed project -- including one
whose CSV was edited after load -- keeps the readers' original behaviour (None here).
Used by DAY0-Prepare/12-ztp-monitor.py, whose monitor cycle keeps no local reader of the committed
parent beyond its governed set; it reads only the parent that release_inventory_for_csv itself reads.
monitor/generate-monitor-html.py keeps an identical local copy because its private-tree workflows
stage the page generator with a fixed file list.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

if __package__:
    from .project_contract import release_inventory_for_csv
else:
    from project_contract import release_inventory_for_csv


def committed_mini_inventory(csv_path: Path):
    """Committed mini selection for this CSV, else None (ordinary or uncommitted project)."""
    try:
        selected = release_inventory_for_csv(csv_path)
    except ValueError:
        if _declares_mini_inventory(csv_path):
            raise
        return None
    if selected is None or selected.effective_path == selected.source_path:
        return None
    return selected


def _declares_mini_inventory(csv_path: Path) -> bool:
    """Whether the logical or resolved project is a mini project whose authority failed.

    Mini: the committed parent declares generated_inputs, or no usable parent can be read while the
    project still holds a derived .load-inventory-* directory (the authority is missing or damaged).
    """
    logical = Path(os.path.abspath(os.fspath(csv_path)))
    for path in (logical, logical.resolve(strict=False)):
        project = path.parent.parent if path.parent.name.startswith(".load-inventory-") else path.parent
        try:
            parent = json.loads((project / "99-output-ztp/current-release.json").read_text(encoding="utf-8"))
        except (OSError, UnicodeError, ValueError):
            parent = None
        if isinstance(parent, dict) and "generated_inputs" in parent:
            return True
        if (not (isinstance(parent, dict) and isinstance(parent.get("inputs"), dict))
                and any(project.glob(".load-inventory-*"))):
            return True
    return False
