"""Merge an ETH full config with the effective minimal config; never choose a side on conflict."""
from copy import deepcopy


def _combine(left, right, path):
    if isinstance(left, dict) and isinstance(right, dict):
        for key, item in right.items():
            left[key] = (_combine(left[key], item, f"{path}.{key}")
                         if key in left else deepcopy(item))
        return left
    if type(left) is not type(right) or left != right:
        raise ValueError(f"full/minimal 配置冲突：{path}")
    return left


def merge_minimal_system(full, minimal):
    """Preserve all full operations; merge only into the sole mapping set."""
    result = deepcopy(full)
    ops = result if isinstance(result, list) else [result]
    targets = [entry["set"] for entry in ops if isinstance(entry, dict) and "set" in entry]
    if len(targets) != 1 or not isinstance(targets[0], dict):
        raise ValueError("full 配置必须恰有一个 mapping set")
    if not (isinstance(minimal, list) and len(minimal) == 1 and isinstance(minimal[0], dict)
            and minimal[0].keys() == {"set"} and isinstance(minimal[0]["set"], dict)
            and minimal[0]["set"].keys() == {"system"} and isinstance(minimal[0]["set"]["system"], dict)):
        raise ValueError("ETH 最小配置只能包含 set.system")
    for key in minimal[0]["set"]["system"]:
        if key not in {"aaa", "config", "date-time", "dns", "ntp"}:
            raise ValueError(f"ETH 最小配置不允许路径 set.system.{key}")
    _combine(targets[0], minimal[0]["set"], "set")
    return result
