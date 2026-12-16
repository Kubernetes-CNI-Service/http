"""Normalize global NTP server entries. No filesystem, DNS or clock access."""
from collections.abc import Mapping
from dataclasses import dataclass
import ipaddress
import re
from types import MappingProxyType
import warnings


NTP_SERVER_OPTIONS = {"iburst": ("enabled", "disabled"), "state": ("enabled", "disabled")}
_HOST = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,252}")


@dataclass(frozen=True)
class NtpServer:
    host: str
    identity: str
    explicit: Mapping


def switch_options(server):
    """All switch families use both options; site values override defaults."""
    return {key: server.explicit.get(key, "enabled") for key in NTP_SERVER_OPTIONS}


def parse_ntp_servers(entries, *, path="common.switch.system.ntp.server"):
    """Parse the YAML list. Position diagnostics are zero-based; preserve first spelling."""
    if not isinstance(entries, list):
        raise ValueError(f"{path}: expected a list of NTP servers")
    result = []
    seen = {}
    for index, item in enumerate(entries):
        location = f"{path}[{index}]"
        if isinstance(item, str):
            host, opts = item, {}
        elif isinstance(item, Mapping) and len(item) == 1:
            host, opts = next(iter(item.items()))
            if opts is None:
                opts = {}
            if not isinstance(opts, Mapping):
                raise ValueError(f"{location}: server parameters must be a mapping or empty")
        else:
            raise ValueError(f"{location}: expected a server name or a one-server mapping; fill in an empty entry")
        if not isinstance(host, str):
            raise ValueError(f"{location}: invalid NTP server name or address")
        host = host.strip()
        # Only a valid IP literal may bypass the hostname's initial alphanumeric.
        # Keep the original character policy (including rejecting zone suffixes).
        if not _HOST.fullmatch(host):
            try:
                if not host.startswith("::") or "%" in host:
                    raise ValueError
                ipaddress.IPv6Address(host)
            except ValueError:
                raise ValueError(f"{location}: invalid NTP server name or address") from None
        try:
            identity = str(ipaddress.ip_address(host))
        except ValueError:
            identity = host.rstrip(".").casefold()
        for key, value in opts.items():
            if key not in NTP_SERVER_OPTIONS:
                raise ValueError(f"{location}: unknown NTP option; expected iburst or state")
            if not isinstance(value, str) or value not in NTP_SERVER_OPTIONS[key]:
                raise ValueError(f"{location}.{key}: expected the string enabled or disabled (not a YAML boolean)")
        server = NtpServer(host, identity, MappingProxyType(dict(opts)))
        if identity in seen:
            prior, first = seen[identity]
            if switch_options(prior) != switch_options(server):
                raise ValueError(f"{location}: conflicting NTP options for duplicate server first set at {first}")
            warnings.warn(f"{location}: duplicate NTP server; keeping first entry at {first}",
                          UserWarning, stacklevel=2)
            continue
        seen[identity] = server, location
        result.append(server)
    return result


def server_hosts(servers):
    """Chrony/host readers only need names, after shared validation and deduplication."""
    return [server.host for server in servers]


def nvue_server_mapping(servers):
    return {server.host: switch_options(server) for server in servers}


def nvos_server_commands(servers):
    """Build argv only. Never shell-quote, run NVUE or contact a device here."""
    return [["nv", "set", "system", "ntp", "server", server.host, key, value]
            for server in servers for key, value in switch_options(server).items()]
