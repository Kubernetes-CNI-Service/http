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


def management_document(hostname, row, system, *, nvos=False):
    """Construct a device-specific mini without changing the shared system baseline."""
    from ipaddress import IPv4Address, IPv4Interface

    interfaces = {}
    for name in ("eth0", "eth1"):
        if name == "eth1" and not row.get("has_eth1"):
            continue
        cidr = row.get(name + "_ip_cidr") or row[name + "_ip"]
        if "/" not in cidr and name + "_pfx" in row:
            cidr = f"{cidr}/{row[name + '_pfx']}"
        if "/" not in cidr:
            raise ValueError(f"{hostname}: missing {name} prefix")
        ipv4 = {"address": {str(IPv4Interface(cidr)): {}}}
        gateway = row.get(name + "_gw")
        if gateway and gateway.upper() != "NA":
            ipv4["gateway"] = {str(IPv4Address(gateway)): {}}
        interfaces[name] = {"ipv4": ipv4, "type": "eth"}
        if not nvos:
            interfaces[name]["vrf"] = "mgmt"
    if nvos:
        interfaces["lo"] = {
            "acl": {key: {"inbound": {"control-plane": {}}}
                    for key in ("acl-default-loopback", "acl-default-loopback-ipv6")},
            "type": "loopback",
        }
    return [{"set": {"interface": interfaces, "system": dict(deepcopy(system), hostname=hostname)}}]


def merge_device_management(candidate, mini):
    """Overlay only owned fields after the caller verifies the original credentials."""
    result = deepcopy(candidate)
    ops = result if isinstance(result, list) else [result]
    blocks = [op["set"] for op in ops if isinstance(op, dict) and "set" in op]
    if len(blocks) != 1 or not isinstance(blocks[0], dict):
        raise ValueError("mini requires a single set mapping")
    block = blocks[0]
    base = mini[0]["set"]

    def mapping(parent, key):
        value = parent.setdefault(key, {})
        if not isinstance(value, dict):
            raise ValueError(f"mini requires a mapping for {key}")
        return value

    def overlay(target, source):
        for key, value in source.items():
            if isinstance(value, dict):
                overlay(mapping(target, key), value)
            else:
                target[key] = value

    system = mapping(block, "system")
    if "hostname" in system and system["hostname"] != base["system"]["hostname"]:
        raise ValueError("external hostname differs from CSV")
    for key in ("dns", "ntp"):
        if "server" in base["system"].get(key, {}):
            mapping(system, key).pop("server", None)
    overlay(system, base["system"])
    interfaces = mapping(block, "interface")
    for name, managed in base["interface"].items():
        interface = mapping(interfaces, name)
        if "ipv4" in managed:
            ipv4 = mapping(interface, "ipv4")
            ipv4.pop("address", None)
            ipv4.pop("gateway", None)
        overlay(interface, managed)
    return result
