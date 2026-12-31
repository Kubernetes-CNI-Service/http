#!/usr/bin/env python3
"""Shared deployment-project schema and transfer exclusion contract."""

from __future__ import annotations

import copy
from contextlib import contextmanager
from collections.abc import Mapping
import csv
import fcntl
import fnmatch
import hashlib
import io
import ipaddress
import json
import os
import posixpath
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
import re
import stat
import sys
from types import MappingProxyType
from typing import Callable, Iterable, NamedTuple
import urllib.parse

import yaml

class PrivatePublicationSourceError(RuntimeError):
    """Fatal private-publication admission HOLD, not ordinary report tolerance."""


GLOBAL_SCHEMA_VERSION = 1
CURRENT_GLOBAL_SCHEMA_VERSION = 2
SUPPORTED_GLOBAL_SCHEMA_VERSIONS = frozenset({1, 2})
MIN_CONTINUOUS_INTERVAL_MINUTES = 10
MAX_CONTINUOUS_INTERVAL_MINUTES = 240
MIN_CONTINUOUS_BACKUP_INTERVAL_MINUTES = (
    MIN_CONTINUOUS_INTERVAL_MINUTES * 6
)
MAX_CONTINUOUS_BACKUP_INTERVAL_MINUTES = (
    MAX_CONTINUOUS_INTERVAL_MINUTES * 6
)
AIR_UNCONNECTED_ENDPOINT = "unconnected"
AIR_OUTBOUND_ENDPOINT = "outbound"
_MAC_ADDRESS = re.compile(r"^[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}$")
_ISSUE_TRACKER_SPREADSHEET_ID = re.compile(r"^[A-Za-z0-9_-]{20,}$")
_ISSUE_TRACKER_URL_RE = re.compile(
    r"^https://docs\.google\.com/spreadsheets/(?:u/[0-9]+/)?d/([A-Za-z0-9_-]{20,})(?:[/?#].*)?$"
)
_ISSUE_TRACKER_INSTANCE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_ISSUE_TRACKER_PATH = "common.mgmt.issue-tracker"
# REQ7 (owner 2026-10-23): the Google service account key the online sync uses, a plain .json file
# name inside the project directory; never a path, never linked into the published tree.
_ISSUE_TRACKER_CREDENTIALS = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*\.json$")
DEFAULT_ISSUE_TRACKER_CREDENTIALS = "cre.json"

# v3.1.22 REQ19: non-public script directories receiving `project-files -> .../activate-project`.
PROJECT_FILES_LINK_NAME = "project-files"
PROJECT_FILES_LINK_DIRS: tuple[str, ...] = (
    "tools",
    "infra",
    "monitor/issue-tracker",
    "ethernet/monitor",
    "spectrumX/monitor",
    "infiniband/monitor",
    "nvlink/monitor",
    "infiniband/bringup",
    "infiniband/bringup/xdr-initial-setup",
    "infiniband/bringup/xdr-upgrade",
    "infiniband/bringup/ufm-setup-upgrade",
    "nvlink/bringup",
    "nvlink/bringup/initial-setup",
    "nvlink/bringup/upgrade",
    "nvlink/bringup/nmx-setup",
    "ztp/backup",
)


def project_files_link_target(
    link_dir: str,
    *,
    active_pointer: str = "DAY0-Prepare/activate-project",
) -> str:
    """Relative symlink target `<relpath>/DAY0-Prepare/activate-project` for one `PROJECT_FILES_LINK_DIRS` entry."""
    cleaned = str(link_dir or "").strip().strip("/")
    if not cleaned:
        raise ValueError("link_dir must be a non-empty relative directory path")
    return posixpath.relpath(active_pointer, cleaned)


# v3.1.22 P1 / REQ26 constants.
YAML_FILE_SWITCH_FAMILIES: tuple[str, ...] = ("eth", "spx", "ib", "nvl")
SWITCH_CONFIG_FAMILIES: frozenset[str] = frozenset(YAML_FILE_SWITCH_FAMILIES)
_YAML_FILE_SITE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,80}$")
_BCM_PATH = "common.mgmt.bcm"
DEFAULT_BCM_CERT = "bcm-admin.pem"
DEFAULT_BCM_KEY = "bcm-admin.key"
DEFAULT_MINERVA_CERT = "minerva.pem"
DEFAULT_MINERVA_KEY = "minerva.key"
_BCM_CERT_FILE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*\.(?:pem|crt|cer)$")
_BCM_KEY_FILE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*\.(?:key|pem)$")
HOST_INTERFACES_FILENAME = "04-host-interfaces.csv"
HOST_INTERFACES_COLUMNS: tuple[str, ...] = (
    "source", "hostname", "sn", "interface", "mac", "ip", "bond_master", "timestamp",
)
DEFAULT_HOST_PORT_MAPPINGS: Mapping[str, str] = MappingProxyType({
    "bmc": "rf0",
    "ipmi": "rf0",
    "mgmt": "eth0",
})
ETH_VALIDATION_PROVENANCE_SCHEMA = "eth-validation-provenance-v2"

# One shared authority for switch families whose schema contains a managed
# bootstrap credential. The ordered tuple is operator-facing; the schema set
# is intentionally separate so tests fail closed if a new switch family is
# added without a credential path.
SWITCH_SCHEMA_FAMILIES = frozenset({"eth", "ib", "nvl", "spx"})
SWITCH_CREDENTIAL_FAMILY_ORDER = ("eth", "ib", "nvl", "spx")
SWITCH_CREDENTIAL_PATHS = MappingProxyType({
    "spx": ("system", "aaa", "user", "cumulus", "hashed-password"),
    "eth": ("system", "aaa", "user", "cumulus", "hashed-password"),
    "ib": ("system", "aaa", "user", "admin", "password"),
    "nvl": ("system", "aaa", "user", "admin", "password"),
})

# A collection cycle has one immutable, ordered set of child authorities for
# each supported scope.  The mapping proxy is intentional: slot order is part
# of the evidence contract and must not be process-global mutable state.
COLLECTION_CYCLE_SOURCE_SLOTS = MappingProxyType({
    "air": ("ethernet/air",),
    "prod": (
        "ethernet/prod",
        "infiniband/prod",
        "nvlink/prod",
    ),
    "all": (
        "ethernet/air",
        "ethernet/prod",
        "infiniband/prod",
        "nvlink/prod",
    ),
})

# Machine-readable reasons only.  Consumers must branch on these values, not
# on prose or substrings.  Keep the tuple ordered for deterministic summaries.
COLLECTION_CYCLE_QUALIFICATION_REASONS = (
    "legacy",
    "partial",
    "failed",
)

# Pure-layer authority for the nested durable failed-device schema.  The
# worker retains interim parity assertions while its existing constants are
# migrated to consume these names during B3 worker implementation.
COLLECTION_CYCLE_FAILED_DEVICE_OPERATIONS = (
    "collection",
    "ssh_prepare",
)
YAML_BACKUP_FAILED_DEVICE_OPERATIONS = (
    "connect",
    "yaml_backup",
)
COLLECTION_CYCLE_MAX_FAILED_DEVICES = 10000
COLLECTION_CYCLE_MAX_FAILED_DEVICE_TEXT_BYTES = 1024
# Persistence renders sequences as fixed-width decimal filenames.  Keep the
# numeric authority here so every consumer shares the same value space.
COLLECTION_CYCLE_MAX_SEQUENCE = 10**20 - 1

_COLLECTION_CYCLE_IDENTITY_KEYS = frozenset({
    "project_key",
    "scope",
    "source",
    "sequence",
    "run_token",
    "cycle_id",
})
_COLLECTION_CYCLE_RESULT_KEYS = frozenset({
    "schema_version",
    "task",
    *_COLLECTION_CYCLE_IDENTITY_KEYS,
    "source_slot",
    "state",
    "planned",
    "succeeded",
    "failed_count",
    "failed_devices",
    "evidence",
    "envelope",
    "input_inventory_sha256",
})
_COLLECTION_CYCLE_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_COLLECTION_CYCLE_UUID4_HEX = re.compile(
    r"^[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}$"
)
_EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()


DEFAULT_HTTP_PORT = 80


def default_http_root(anchor: Path | str | None = None) -> Path:
    """Resolve the active repository root dynamically from tools/project_contract.py."""
    resolved = Path(__file__ if anchor is None else anchor).resolve()
    candidate = resolved.parents[1] if len(resolved.parents) > 1 else resolved.parent
    if str(candidate) == "/":
        return resolved.parent
    return candidate


REPOSITORY_ROOT = default_http_root()
DEFAULT_HTTP_ROOT = REPOSITORY_ROOT
DEFAULT_IBSW_PACKAGE_DIR = str(REPOSITORY_ROOT)

if __package__:
    from . import project_pointer as _project_pointer
else:
    import project_pointer as _project_pointer

REHYDRATE_RECEIPT_NAME = _project_pointer.REHYDRATE_RECEIPT_NAME
REHYDRATE_READY_NAME = _project_pointer.REHYDRATE_READY_NAME
REHYDRATE_COMMIT_NAME = _project_pointer.REHYDRATE_COMMIT_NAME
_REHYDRATE_RECEIPT_MAX_BYTES = _project_pointer._REHYDRATE_RECEIPT_MAX_BYTES
_REHYDRATE_MARKER_MAX_BYTES = _project_pointer._REHYDRATE_MARKER_MAX_BYTES
_REHYDRATE_RECEIPT_KEYS = _project_pointer._REHYDRATE_RECEIPT_KEYS
_REHYDRATE_MARKER_KEYS = _project_pointer._REHYDRATE_MARKER_KEYS


def _read_rehydrate_control(directory_fd: int, name: str, limit: int) -> bytes | None:
    """Read one local restore control through the unique standard-library authority."""
    return _project_pointer._read_rehydrate_control(directory_fd, name, limit)


def require_project_eligible(project: Path) -> None:
    """Keep the legacy current-reader hook while sharing the eligibility algorithm."""
    return _project_pointer._require_project_eligible(project, _read_rehydrate_control)


_MULTI_ADDRESS_HTTP_FIELDS = frozenset({
    "common.mgmt.http.address",
    "common.mgmt.http",
})


@dataclass(frozen=True, order=True)
class ServiceEndpoint:
    """One validated IPv4 HTTP service endpoint."""

    address: ipaddress.IPv4Address
    port: int = DEFAULT_HTTP_PORT
    addresses: tuple[str, ...] = field(default=(), compare=False, repr=False)

    def __post_init__(self) -> None:
        if not self.addresses:
            object.__setattr__(self, "addresses", (str(self.address),))

    @property
    def host(self) -> str:
        return str(self.address)

    @property
    def endpoints(self) -> tuple[ServiceEndpoint, ...]:
        return tuple(
            ServiceEndpoint(ipaddress.IPv4Address(item), self.port)
            for item in self.addresses
        )

    @property
    def origin(self) -> str:
        if self.port == DEFAULT_HTTP_PORT:
            return f"http://{self.host}"
        return f"http://{self.host}:{self.port}"

    @property
    def listen_directive(self) -> str:
        return f"Listen {self.host}:{self.port}"


def validate_service_endpoint(
    address: object,
    port: object = None,
    *,
    field: str,
    allow_list: bool | None = None,
) -> ServiceEndpoint:
    """Return a canonical, usable unicast IPv4 service endpoint."""
    resolved_port = DEFAULT_HTTP_PORT if port is None else port
    list_permitted = (
        field in _MULTI_ADDRESS_HTTP_FIELDS
        if allow_list is None
        else bool(allow_list)
    )
    if list_permitted and isinstance(address, list):
        if not address:
            raise ValueError(f"{field} must not be an empty list")
        if (
            isinstance(resolved_port, bool)
            or not isinstance(resolved_port, int)
            or not 1 <= resolved_port <= 65535
        ):
            raise ValueError(f"{field} port must be an integer from 1 through 65535")
        parsed_hosts: list[str] = []
        primary: ipaddress.IPv4Address | None = None
        for index, item in enumerate(address):
            if isinstance(item, list):
                raise ValueError(f"{field}[{index}] must be a valid IPv4 address")
            single = validate_service_endpoint(
                item, resolved_port, field=f"{field}[{index}]", allow_list=False,
            )
            if single.host in parsed_hosts:
                raise ValueError(
                    f"{field} contains duplicate IPv4 address: {single.host}"
                )
            if primary is None:
                primary = single.address
            parsed_hosts.append(single.host)
        assert primary is not None
        return ServiceEndpoint(primary, resolved_port, addresses=tuple(parsed_hosts))

    raw_text = str(address)
    try:
        parsed = ipaddress.IPv4Address(raw_text)
    except ipaddress.AddressValueError as exc:
        raise ValueError(f"{field} must be a valid IPv4 address") from exc
    if raw_text != str(parsed):
        raise ValueError(f"{field} must use canonical IPv4 text")
    if (
        parsed.is_unspecified
        or parsed.is_multicast
        or parsed.is_loopback
        or parsed.is_link_local
        or int(parsed) == 0xFFFFFFFF
    ):
        raise ValueError(f"{field} must be a usable unicast service address")

    if (
        isinstance(resolved_port, bool)
        or not isinstance(resolved_port, int)
        or not 1 <= resolved_port <= 65535
    ):
        raise ValueError(f"{field} port must be an integer from 1 through 65535")
    return ServiceEndpoint(parsed, resolved_port)


def validate_service_endpoints(
    address: object, port: object = None, *, field: str = "common.mgmt.http.address",
) -> tuple[ServiceEndpoint, ...]:
    """Validate single IPv4 or non-empty unique IPv4 list into ordered ServiceEndpoints."""
    return validate_service_endpoint(
        address, port, field=field, allow_list=True,
    ).endpoints


def validate_dhcp_subnet_placements(
    rows: Iterable[tuple[int, Mapping[str, object]]],
    *, service_ips: Iterable[str] = (),
) -> None:
    """Check DHCP pool and service address placement without reading or writing files.

    The caller owns the CSV header and platform-profile contract.  Every
    declared ZTP endpoint is included in the derived service set so an address
    on one row cannot accidentally fall into another row's dynamic pool.
    """
    placements = []
    derived_service_ips = []
    for lineno, row in rows:
        raw_service_ip = str(row.get("ztp_service_ip") or "").strip()
        service_address = None
        if raw_service_ip:
            try:
                service_address = validate_service_endpoint(
                    raw_service_ip,
                    field=f"DHCP subnet CSV 第 {lineno} 行 ztp_service_ip",
                ).address
            except ValueError as exc:
                raise ValueError(
                    f"DHCP subnet CSV 第 {lineno} 行 "
                    f"ztp_service_ip={raw_service_ip!r} 不是可用单播地址"
                ) from exc
            derived_service_ips.append(str(service_address))
        try:
            network = ipaddress.IPv4Network(
                f"{row['subnet'].strip()}/{row['netmask'].strip()}", strict=False,
            )
            start = ipaddress.IPv4Address(row["range_start"].strip())
            end = ipaddress.IPv4Address(row["range_end"].strip())
            router = ipaddress.IPv4Address(row["routers"].strip())
        except (ValueError, AttributeError) as exc:
            raise ValueError(
                f"DHCP subnet CSV 第 {lineno} 行网络字段无效：{exc}"
            ) from exc
        if start not in network or end not in network or router not in network or start > end:
            raise ValueError(
                f"DHCP subnet CSV 第 {lineno} 行 range/router 不属于 {network}"
            )
        if start <= router <= end:
            raise ValueError(
                f"DHCP subnet CSV 第 {lineno} 行 routers={router} "
                f"落入动态 range {start}-{end}"
            )
        if service_address is not None and service_address in network:
            if service_address in (network.network_address, network.broadcast_address):
                raise ValueError(
                    f"DHCP subnet CSV 第 {lineno} 行 "
                    f"ztp_service_ip={service_address} 不是 {network} 的可用主机地址"
                )
            if start <= service_address <= end:
                raise ValueError(
                    f"DHCP subnet CSV 第 {lineno} 行 "
                    f"ztp_service_ip={service_address} 落入动态 range {start}-{end}"
                )
        placements.append((lineno, network, start, end))

    addresses = []
    for raw_service_ip in dict.fromkeys((*derived_service_ips, *service_ips)):
        try:
            addresses.append(ipaddress.IPv4Address(raw_service_ip))
        except ipaddress.AddressValueError as exc:
            raise ValueError(f"推导出的 service_ip={raw_service_ip!r} 无效") from exc
    for lineno, network, start, end in placements:
        for service_address in addresses:
            if service_address in network and start <= service_address <= end:
                raise ValueError(
                    f"DHCP subnet CSV 第 {lineno} 行 service_ip={service_address} "
                    f"落入动态 range {start}-{end}"
                )


def merge_http_listener_addresses(
    ztp_service_ips: Iterable[object], http_address: object | None,
) -> tuple[str, ...]:
    """Return canonical exact HTTP listeners without changing ZTP identity.

    ``None`` means no independently declared HTTP address. Every present
    address is validated before numeric sorting and de-duplication.
    """
    addresses = {
        validate_service_endpoint(value, field="ZTP service IPv4").host
        for value in ztp_service_ips
    }
    if http_address is not None:
        addresses.update(validate_service_endpoint(
            http_address, field="common.mgmt.http.address"
        ).addresses)
    return tuple(sorted(addresses, key=ipaddress.IPv4Address))


def validate_http_listener_ownership(
    address: object,
    owners: Iterable[Mapping[str, object]],
    *,
    allowlist: Iterable[str] = (),
) -> tuple[dict[str, object], ...]:
    """Validate every observed owner of an HTTP address before any write.

    An absent allowlist does not impose a single-owner limit.  A configured
    allowlist is a ceiling on *currently listener-capable* owners; down or
    otherwise ineligible owners remain in the returned diagnostics.
    """
    endpoint = validate_service_endpoint(
        address, field="common.mgmt.http.address", allow_list=False,
    )
    if isinstance(owners, (str, bytes, Mapping)):
        raise ValueError("HTTP listener owners must be an iterable of records")
    try:
        raw_owners = tuple(owners)
    except TypeError as exc:
        raise ValueError("HTTP listener owners must be iterable") from exc

    normalized: list[dict[str, object]] = []
    seen_names: set[str] = set()
    seen_indexes: set[int] = set()
    for position, record in enumerate(raw_owners):
        if not isinstance(record, Mapping):
            raise ValueError(f"HTTP listener owner[{position}] must be a record")
        name = record.get("ifname")
        index = record.get("ifindex")
        eligible = record.get("eligible")
        reason = record.get("reason")
        if (
            not isinstance(name, str)
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}", name)
        ):
            raise ValueError(f"HTTP listener owner[{position}] has unsafe ifname")
        if isinstance(index, bool) or not isinstance(index, int) or index <= 0:
            raise ValueError(f"HTTP listener owner {name} has invalid ifindex")
        if not isinstance(eligible, bool):
            raise ValueError(f"HTTP listener owner {name} lacks eligibility")
        if eligible and reason is not None:
            raise ValueError(f"eligible HTTP listener owner {name} has a reason")
        if not eligible and (not isinstance(reason, str) or not reason.strip()):
            raise ValueError(f"ineligible HTTP listener owner {name} lacks a reason")
        if name in seen_names or index in seen_indexes:
            raise ValueError(f"duplicate HTTP listener owner {name}/{index}")
        seen_names.add(name)
        seen_indexes.add(index)
        normalized.append({
            "ifname": name,
            "ifindex": index,
            "eligible": eligible,
            "reason": reason,
        })
    normalized.sort(key=lambda owner: (owner["ifindex"], owner["ifname"]))
    detail = ", ".join(
        f"{owner['ifname']}[{owner['ifindex']}]:"
        + ("eligible" if owner["eligible"] else str(owner["reason"]))
        for owner in normalized
    ) or "none observed"
    eligible_names = {str(owner["ifname"]) for owner in normalized if owner["eligible"]}
    if not eligible_names:
        raise ValueError(
            f"HTTP listener {endpoint.host} has no listener-capable owner; "
            f"observed owners: {detail}"
        )

    if isinstance(allowlist, (str, bytes, Mapping)):
        raise ValueError("HTTP listener allowlist must be interface names")
    try:
        allowed = tuple(allowlist)
    except TypeError as exc:
        raise ValueError("HTTP listener allowlist must be iterable") from exc
    for name in allowed:
        if (
            not isinstance(name, str)
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}", name)
        ):
            raise ValueError(f"HTTP listener allowlist has unsafe name: {name!r}")
    if len(set(allowed)) != len(allowed):
        raise ValueError("HTTP listener allowlist contains duplicate names")
    if allowed and not eligible_names <= set(allowed):
        raise ValueError(
            f"HTTP listener {endpoint.host} has listener-capable owners outside "
            f"allowlist {sorted(allowed)}; observed owners: {detail}"
        )
    return tuple(normalized)


AUDIENCE_DEVICE = "device"
AUDIENCE_MACHINE = "machine"
AUDIENCE_HUMAN = "human"
CHANNELS = (
    "dhcp-provision-url",
    "dhcp-bootfile",
    "bootstrap-origin",
    "bootstrap-manual-oob",
    "bootstrap-manual-oobofoob",
    "nvos-commands-list",
    "nvos-provisioning",
    "pubkey",
    "image",
    "manual-ztp",
    "apt-repository",
    "console-monitor",
)


def service_url(
    endpoint: ServiceEndpoint, path: str, *, channel: str, prefix: str = "",
) -> str:
    """Construct a channel-attributed service URL from one validated endpoint."""
    if not isinstance(endpoint, ServiceEndpoint):
        raise ValueError("HTTP service URL requires a ServiceEndpoint")
    if channel not in CHANNELS:
        raise ValueError(f"unknown HTTP service URL channel: {channel}")
    if not isinstance(path, str) or (path and not path.startswith("/")):
        raise ValueError("HTTP service URL path must be empty or absolute")
    if prefix:
        prefix = validate_ztp_url_prefix(prefix)
    return f"{endpoint.origin}{prefix}{path}"


@dataclass(frozen=True, order=True)
class PublishedUrl:
    """One enumerable URL, with its consumer audience and source channel."""

    url: str
    endpoint: ServiceEndpoint
    audience: str
    channel: str
    path: str
    consumer: str


@dataclass(frozen=True)
class PublicationPlan:
    """Primitive project inputs for a pure URL-publication enumeration."""

    endpoints_by_role: tuple[tuple[str, tuple[ServiceEndpoint, ...]], ...]
    boot_endpoints: tuple[ServiceEndpoint, ...]
    ztp_prefix: str
    pubkey_names: tuple[str, ...]
    image_names: tuple[tuple[str, str], ...]
    apt_endpoint: ServiceEndpoint | None


def device_visible_urls(plan: PublicationPlan) -> tuple[PublishedUrl, ...]:
    """Enumerate all project HTTP URLs in deterministic order, including device URLs."""
    prefix = validate_ztp_url_prefix(plan.ztp_prefix)
    rows: list[PublishedUrl] = []
    bootstrap_by_role = {
        "air_oob": "ztp-bootstrap_oob.sh",
        "prod_oob": "ztp-bootstrap_oob.sh",
        "air_oobofoob": "ztp-bootstrap_oobofoob.sh",
        "prod_oobofoob": "ztp-bootstrap_oobofoob.sh",
    }
    all_endpoints: set[ServiceEndpoint] = set(plan.boot_endpoints)
    for role, endpoints in plan.endpoints_by_role:
        if role not in bootstrap_by_role:
            raise ValueError(f"unknown ZTP publication role: {role}")
        script = bootstrap_by_role[role]
        for endpoint in endpoints:
            all_endpoints.add(endpoint)
            path = f"/{script}"
            rows.append(PublishedUrl(
                service_url(endpoint, path, prefix=prefix,
                            channel="dhcp-provision-url"),
                endpoint, AUDIENCE_DEVICE, "dhcp-provision-url",
                f"{prefix}{path}", "DHCP option 239",
            ))
            rows.append(PublishedUrl(
                service_url(endpoint, "", channel="bootstrap-origin"),
                endpoint, AUDIENCE_DEVICE, "bootstrap-origin", "",
                "bootstrap ZTP_SERVER",
            ))
            if role.endswith("oobofoob"):
                rows.append(PublishedUrl(
                    service_url(endpoint, path, prefix=prefix,
                                channel="bootstrap-manual-oobofoob"),
                    endpoint, AUDIENCE_DEVICE, "bootstrap-manual-oobofoob",
                    f"{prefix}{path}", "bootstrap manual URL",
                ))
            else:
                rows.append(PublishedUrl(
                    service_url(endpoint, path, prefix=prefix,
                                channel="bootstrap-manual-oob"),
                    endpoint, AUDIENCE_DEVICE, "bootstrap-manual-oob",
                    f"{prefix}{path}", "bootstrap manual URL",
                ))
            rows.append(PublishedUrl(
                service_url(endpoint, path, prefix=prefix,
                            channel="manual-ztp"),
                endpoint, AUDIENCE_DEVICE, "manual-ztp",
                f"{prefix}{path}", "manual ZTP handout",
            ))
    for endpoint in plan.boot_endpoints:
        rows.append(PublishedUrl(
            service_url(endpoint, "/ztp.json", prefix=prefix,
                        channel="dhcp-bootfile"),
            endpoint, AUDIENCE_DEVICE, "dhcp-bootfile", f"{prefix}/ztp.json",
            "DHCP option 67",
        ))
        rows.append(PublishedUrl(
            service_url(endpoint, "/config/nvos/disable-password-hardening.nv",
                        prefix=prefix, channel="nvos-commands-list"),
            endpoint, AUDIENCE_DEVICE, "nvos-commands-list",
            f"{prefix}/config/nvos/disable-password-hardening.nv",
            "ztp.json commands list",
        ))
        rows.append(PublishedUrl(
            service_url(endpoint, "/ztp-bootstrap_oob.sh", prefix=prefix,
                        channel="nvos-provisioning"),
            endpoint, AUDIENCE_DEVICE, "nvos-provisioning",
            f"{prefix}/ztp-bootstrap_oob.sh", "ztp.json provisioning",
        ))
    for endpoint in sorted(all_endpoints):
        for name in plan.pubkey_names:
            path = f"/config/publickey/{name}"
            rows.append(PublishedUrl(
                service_url(endpoint, path, prefix=prefix, channel="pubkey"),
                endpoint, AUDIENCE_DEVICE, "pubkey", f"{prefix}{path}",
                "bootstrap public key",
            ))
        for platform, name in plan.image_names:
            if platform not in {"cumulus", "nvos"}:
                raise ValueError(f"unknown image platform: {platform}")
            path = f"/image/{platform}/{name}"
            rows.append(PublishedUrl(
                service_url(endpoint, path, prefix=prefix, channel="image"),
                endpoint, AUDIENCE_DEVICE, "image", f"{prefix}{path}",
                "switch image",
            ))
        rows.append(PublishedUrl(
            service_url(endpoint, "/monitor", channel="console-monitor"),
            endpoint, AUDIENCE_HUMAN, "console-monitor", "/monitor",
            "operator monitor link",
        ))
    if plan.apt_endpoint is not None:
        endpoint = plan.apt_endpoint
        rows.append(PublishedUrl(
            service_url(endpoint, "/apps", channel="apt-repository"),
            endpoint, AUDIENCE_MACHINE, "apt-repository", "/apps",
            "managed-server APT source",
        ))
    return tuple(sorted(set(rows)))


def validate_local_service_endpoint(
    address: object,
    port: object = None,
    *,
    field: str,
    local_addresses: Callable[[], Iterable[object]],
) -> ServiceEndpoint:
    """Require presence on at least one local interface.

    Duplicate assignments are tolerated.  This locality rule relies on the
    owner assumption that deployment-server interface and route configuration
    are otherwise correct.
    """
    endpoint = validate_service_endpoint(address, port, field=field)
    try:
        available = {
            validate_service_endpoint(value, field=field).address
            for value in local_addresses()
        }
    except (OSError, TypeError, ValueError) as exc:
        raise ValueError(f"{field} could not enumerate local IPv4 addresses") from exc
    if endpoint.address not in available:
        raise ValueError(
            f"{field} must be assigned to this host; deployment-server "
            "interface and route configuration are assumed correct"
        )
    return endpoint


def collection_cycle_source_slots(scope: object, *, include_spx: bool = False) -> tuple[str, ...]:
    """Return the immutable ordered child slots for one exact scope."""
    if not isinstance(scope, str) or scope not in COLLECTION_CYCLE_SOURCE_SLOTS:
        raise ValueError("collection cycle scope must be air, prod, or all")
    slots = COLLECTION_CYCLE_SOURCE_SLOTS[scope]
    if include_spx and scope != "air":
        pos = slots.index("ethernet/prod") + 1
        return (*slots[:pos], "spx/prod", *slots[pos:])
    return slots


def canonical_collection_cycle_json(value: object) -> bytes:
    """Serialize collection evidence as compact sorted UTF-8 JSON bytes."""
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def collection_cycle_project_key(active_identity: object) -> str:
    """Hash the active project identity without normalizing its bytes."""
    if not isinstance(active_identity, str):
        raise TypeError("active project identity must be text")
    return hashlib.sha256(active_identity.encode("utf-8")).hexdigest()


def validate_collection_cycle_sequence(value: object) -> int:
    """Validate a strictly positive, non-boolean cycle sequence."""
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or value <= 0
        or value > COLLECTION_CYCLE_MAX_SEQUENCE
    ):
        raise ValueError("collection cycle sequence is outside the supported range")
    return value


def validate_collection_cycle_run_token(value: object) -> str:
    """Validate the canonical lowercase UUIDv4 token representation."""
    if not isinstance(value, str) or not _COLLECTION_CYCLE_UUID4_HEX.fullmatch(value):
        raise ValueError("collection cycle token must be lowercase UUIDv4 hex")
    return value


def _require_collection_cycle_sha256(value: object, field: str) -> str:
    if not isinstance(value, str) or not _COLLECTION_CYCLE_SHA256.fullmatch(value):
        raise ValueError(f"{field} must be a lowercase SHA-256 digest")
    return value


def build_collection_cycle_identity(
    active_identity: object,
    scope: object,
    sequence: object,
    token: object,
) -> dict[str, object]:
    """Build a content-bound cycle identity from worker-owned inputs.

    The token argument is deliberately a pure/testable seam.  Production
    request and worker boundaries remain responsible for generating it and
    refusing caller-, environment-, CGI-, and child-supplied token authority.
    """
    body = {
        "project_key": collection_cycle_project_key(active_identity),
        "run_token": validate_collection_cycle_run_token(token),
        "scope": scope,
        "sequence": validate_collection_cycle_sequence(sequence),
        "source": "switch_collection",
    }
    collection_cycle_source_slots(scope)
    return {
        **body,
        "cycle_id": hashlib.sha256(
            canonical_collection_cycle_json(body)
        ).hexdigest(),
    }


def validate_collection_cycle_identity(document: object) -> dict[str, object]:
    """Validate an exact collection identity and recompute its cycle id."""
    if not isinstance(document, dict) or set(document) != _COLLECTION_CYCLE_IDENTITY_KEYS:
        raise ValueError("collection cycle identity has invalid keys")
    _require_collection_cycle_sha256(document["project_key"], "project_key")
    collection_cycle_source_slots(document["scope"])
    if document["source"] != "switch_collection":
        raise ValueError("collection cycle identity has invalid source")
    validate_collection_cycle_sequence(document["sequence"])
    validate_collection_cycle_run_token(document["run_token"])
    _require_collection_cycle_sha256(document["cycle_id"], "cycle_id")
    body = {key: document[key] for key in (
        "project_key", "run_token", "scope", "sequence", "source"
    )}
    expected_cycle_id = hashlib.sha256(
        canonical_collection_cycle_json(body)
    ).hexdigest()
    if document["cycle_id"] != expected_cycle_id:
        raise ValueError("collection cycle identity digest mismatch")
    return copy.deepcopy(document)


def _validate_collection_cycle_artifact(value: object, field: str) -> None:
    if not isinstance(value, dict) or set(value) != {"sha256", "size_bytes"}:
        raise ValueError(f"{field} must contain exact digest and size keys")
    digest = _require_collection_cycle_sha256(value["sha256"], f"{field}.sha256")
    size = value["size_bytes"]
    if isinstance(size, bool) or not isinstance(size, int) or size < 0:
        raise ValueError(f"{field}.size_bytes must be a nonnegative integer")
    if size == 0 and digest != _EMPTY_SHA256:
        raise ValueError(f"{field} zero-byte digest must be SHA-256 of empty bytes")


def _validate_collection_cycle_failed_device_text(
    value: object,
    field: str,
    *,
    truncate: bool = False,
) -> str:
    if (
        not isinstance(value, str)
        or not value
        or any(character in value for character in "\x00\r\n")
    ):
        raise ValueError(f"failed device {field} has invalid text")
    encoded = value.encode("utf-8")
    if len(encoded) <= COLLECTION_CYCLE_MAX_FAILED_DEVICE_TEXT_BYTES:
        return value
    if not truncate:
        raise ValueError(f"failed device {field} has invalid text")
    # Legacy evidence was historically sliced by characters.  Preserve as
    # much as can fit without cutting a UTF-8 code point; v2 never truncates.
    return encoded[:COLLECTION_CYCLE_MAX_FAILED_DEVICE_TEXT_BYTES].decode(
        "utf-8", errors="ignore"
    )


def _validate_collection_cycle_failed_devices_v2(
    value: object,
) -> list[dict[str, object]]:
    if not isinstance(value, list):
        raise ValueError("failed_devices must be a list")
    if len(value) > COLLECTION_CYCLE_MAX_FAILED_DEVICES:
        raise ValueError("failed_devices exceeds the device limit")

    normalized: list[dict[str, object]] = []
    seen_hostnames: set[str] = set()
    for item in value:
        if not isinstance(item, dict) or set(item) != {
            "hostname", "operations", "reason"
        }:
            raise ValueError("failed device must contain exact nested keys")
        hostname = _validate_collection_cycle_failed_device_text(
            item["hostname"], "hostname"
        )
        reason = _validate_collection_cycle_failed_device_text(
            item["reason"], "reason"
        )
        operations = item["operations"]
        if not isinstance(operations, list) or not operations:
            raise ValueError("failed device operations must be a nonempty list")
        if not all(
            isinstance(operation, str)
            and operation in COLLECTION_CYCLE_FAILED_DEVICE_OPERATIONS
            for operation in operations
        ):
            raise ValueError("failed device operation is invalid")
        hostname_key = hostname.casefold()
        if hostname_key in seen_hostnames:
            raise ValueError("failed device hostnames must be casefold-unique")
        seen_hostnames.add(hostname_key)
        normalized.append({
            "hostname": hostname,
            "operations": sorted(set(operations)),
            "reason": reason,
        })

    return sorted(normalized, key=lambda item: item["hostname"].casefold())


def _validate_collection_cycle_failed_devices_v1(
    value: object,
) -> list[dict[str, str]]:
    if not isinstance(value, list):
        raise ValueError("failed_devices must be a list")
    if len(value) > COLLECTION_CYCLE_MAX_FAILED_DEVICES:
        raise ValueError("failed_devices exceeds the device limit")

    normalized: list[dict[str, str]] = []
    seen_hostnames: set[str] = set()
    for item in value:
        if not isinstance(item, dict) or set(item) != {
            "hostname", "operation", "reason"
        }:
            raise ValueError("legacy failed device must contain exact nested keys")
        hostname = _validate_collection_cycle_failed_device_text(
            item["hostname"], "hostname"
        )
        operation = _validate_collection_cycle_failed_device_text(
            item["operation"], "operation"
        )
        operations = operation.split(",")
        if (
            not operations
            or operations != sorted(operations)
            or len(operations) != len(set(operations))
            or any(
                value not in COLLECTION_CYCLE_FAILED_DEVICE_OPERATIONS
                for value in operations
            )
        ):
            raise ValueError("legacy failed device operation is invalid")
        reason = _validate_collection_cycle_failed_device_text(
            item["reason"], "reason", truncate=True
        )
        hostname_key = hostname.casefold()
        if hostname_key in seen_hostnames:
            raise ValueError("failed device hostnames must be casefold-unique")
        seen_hostnames.add(hostname_key)
        normalized.append({
            "hostname": hostname,
            "operation": operation,
            "reason": reason,
        })
    return sorted(normalized, key=lambda item: item["hostname"].casefold())


def _validate_collection_cycle_counts(
    payload: dict[str, object],
    *,
    legacy: bool = False,
) -> None:
    for field in ("planned", "succeeded", "failed_count"):
        value = payload[field]
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ValueError(f"{field} must be a nonnegative integer")
    validator = (
        _validate_collection_cycle_failed_devices_v1
        if legacy else _validate_collection_cycle_failed_devices_v2
    )
    failures = validator(payload["failed_devices"])
    payload["failed_devices"] = failures
    if payload["failed_count"] != len(failures):
        raise ValueError("failed_count does not match failed_devices")
    if payload["succeeded"] + payload["failed_count"] != payload["planned"]:
        raise ValueError("collection result counts do not add up")

    state = payload["state"]
    if state not in {"success", "partial", "failed"}:
        raise ValueError("collection child state is invalid")
    if state == "success" and payload["failed_count"] != 0:
        raise ValueError("successful collection result cannot contain failures")
    if state == "partial" and (
        payload["succeeded"] <= 0 or payload["failed_count"] <= 0
    ):
        raise ValueError("partial collection result requires successes and failures")
    if state == "failed" and payload["succeeded"] != 0:
        raise ValueError("failed collection result cannot contain successes")


def validate_collection_cycle_result(
    payload: object,
    *,
    expected_identity: object,
    expected_slot: object,
) -> dict[str, object]:
    """Validate one exact schema-v2 child result against worker authority."""
    identity = validate_collection_cycle_identity(expected_identity)
    if expected_slot not in collection_cycle_source_slots(identity["scope"], include_spx=True):
        raise ValueError("expected collection source slot is outside scope")
    if not isinstance(payload, dict) or set(payload) != _COLLECTION_CYCLE_RESULT_KEYS:
        raise ValueError("collection cycle result has invalid keys")
    if type(payload["schema_version"]) is not int or payload["schema_version"] != 2:
        raise ValueError("collection cycle result schema must be version 2")
    if payload["task"] != "switch_collection":
        raise ValueError("collection cycle result has invalid task")
    normalized = copy.deepcopy(payload)
    embedded_identity = {
        key: normalized[key] for key in _COLLECTION_CYCLE_IDENTITY_KEYS
    }
    validate_collection_cycle_identity(embedded_identity)
    for key in _COLLECTION_CYCLE_IDENTITY_KEYS:
        if (type(normalized[key]) is not type(identity[key])
                or normalized[key] != identity[key]):
            raise ValueError(f"collection cycle result identity mismatch: {key}")
    if normalized["source_slot"] != expected_slot:
        raise ValueError("collection cycle source slot mismatch")
    _validate_collection_cycle_counts(normalized)
    _validate_collection_cycle_artifact(normalized["evidence"], "evidence")
    _validate_collection_cycle_artifact(normalized["envelope"], "envelope")
    _require_collection_cycle_sha256(
        normalized["input_inventory_sha256"], "input_inventory_sha256"
    )
    return normalized


def _validate_collection_cycle_legacy_result(payload: object) -> dict[str, object]:
    """Validate the bounded legacy shape retained only as nonqualifying evidence."""
    keys = {
        "schema_version", "task", "state", "planned", "succeeded",
        "failed_count", "failed_devices",
    }
    if not isinstance(payload, dict) or set(payload) != keys:
        raise ValueError("legacy collection result has invalid keys")
    if type(payload["schema_version"]) is not int or payload["schema_version"] != 1:
        raise ValueError("legacy collection result schema must be version 1")
    if payload["task"] != "switch_collection":
        raise ValueError("legacy collection result has invalid task")
    normalized = copy.deepcopy(payload)
    _validate_collection_cycle_counts(normalized, legacy=True)
    return normalized


def _validate_collection_cycle_html_annotation(value: object) -> dict[str, object]:
    if not isinstance(value, dict) or set(value) != {
        "attempted", "state", "error_sha256"
    }:
        raise ValueError("HTML annotation has invalid keys")
    attempted = value["attempted"]
    state = value["state"]
    error = value["error_sha256"]
    if not isinstance(attempted, bool) or state not in {
        "success", "failed", "not_attempted"
    }:
        raise ValueError("HTML annotation has invalid attempted/state values")
    if attempted != (state != "not_attempted"):
        raise ValueError("HTML attempted and state fields disagree")
    if state == "failed":
        _require_collection_cycle_sha256(error, "html error_sha256")
    elif error is not None:
        raise ValueError("only failed HTML annotations may contain an error digest")
    return copy.deepcopy(value)


def summarize_collection_cycle_results(
    identity: object,
    results: object,
    *,
    html_annotation: object,
    include_spx: bool = False,
) -> dict[str, object]:
    """Validate and canonically order raw child results, then qualify them."""
    validated_identity = validate_collection_cycle_identity(identity)
    slots = collection_cycle_source_slots(validated_identity["scope"], include_spx=include_spx)
    if not isinstance(results, (list, tuple)) or len(results) != len(slots):
        raise ValueError("collection cycle result set does not match scope")

    ordered: dict[str, dict[str, object]] = {}
    reason_set: set[str] = set()
    for index, raw in enumerate(results):
        if isinstance(raw, dict) and raw.get("schema_version") == 1:
            slot = slots[index]
            if slot in ordered:
                raise ValueError("duplicate collection cycle source slot")
            ordered[slot] = _validate_collection_cycle_legacy_result(raw)
            reason_set.add("legacy")
            continue
        if not isinstance(raw, dict):
            raise ValueError("collection cycle child result must be a mapping")
        slot = raw.get("source_slot")
        if slot not in slots or slot in ordered:
            raise ValueError("unknown or duplicate collection cycle source slot")
        validated = validate_collection_cycle_result(
            raw,
            expected_identity=validated_identity,
            expected_slot=slot,
        )
        ordered[slot] = validated
        state = validated["state"]
        if state in {"partial", "failed"}:
            reason_set.add(state)

    if set(ordered) != set(slots):
        raise ValueError("collection cycle result set is missing a source slot")
    canonical_results = [ordered[slot] for slot in slots]
    reasons = [
        reason for reason in COLLECTION_CYCLE_QUALIFICATION_REASONS
        if reason in reason_set
    ]
    slot_counts = {
        slot: {
            "planned": ordered[slot]["planned"],
            "succeeded": ordered[slot]["succeeded"],
            "failed_count": ordered[slot]["failed_count"],
        }
        for slot in slots
    }
    qualifying = not reasons
    complete_empty = qualifying and all(
        slot_counts[slot]["planned"] == 0 for slot in slots
    )
    return {
        "identity": validated_identity,
        "results": canonical_results,
        "qualifying": qualifying,
        "qualification_reasons": reasons,
        "complete_empty": complete_empty,
        "slot_counts": slot_counts,
        "html_annotation": _validate_collection_cycle_html_annotation(
            html_annotation
        ),
    }

# Image-only filename boundary. Keep generic public .pub keys and explicit
# *.service-account.json.example files; private-key basenames include copies.
# This is not a content classifier, nor the live project's transfer policy.
IMAGE_CREDENTIAL_NAME_PATTERNS = (
    "cre.json", "cre.json.*", "*.service-account.json",
    "*.key", "*.pem", "*.p12", "*.pfx", "*.jks", "*.keystore",
    "id_rsa*", "id_ed25519*", "id_ecdsa*", ".ssh", ".env", ".env.*",
    ".control-users.*", "*.htpasswd*",
)


def is_image_credential_name(name: str) -> bool:
    """Match one basename without opening or following its filesystem entry."""
    normalized = name.lower()
    return any(fnmatch.fnmatchcase(normalized, pattern)
               for pattern in IMAGE_CREDENTIAL_NAME_PATTERNS)


def image_credential_docker_patterns() -> tuple[str, ...]:
    """Spell the same ASCII case-insensitive vocabulary for Docker's matcher.

    Consumers pin these ordered final denials; actual Docker COPY, not this
    conversion or Python globbing, proves context membership.
    """
    names = tuple("".join(f"[{char}{char.upper()}]" if "a" <= char <= "z" else char
                          for char in pattern)
                  for pattern in IMAGE_CREDENTIAL_NAME_PATTERNS)
    return tuple("**/" + name for name in names) + ("**/.[sS][sS][hH]/**",)


# Declarative producer authority: setup consumes these mappings to create live
# links; activation consumes the published subset; image policy derives names
# from the entire authority. Paths here never inspect a live project/target.
# Both mappings are literal sections of the G12 table SETUP_LINK_SPECS below.
SETUP_ZTP_MAPPINGS = (
    ("config/cumulus/template/01-global.yaml", "01-global.yaml", "file"),
    ("config/cumulus/template/02-devices_config.csv", "02-devices_config.csv", "file_csv"),
    ("config/cumulus/template/91-devices.yaml", "99-output-eth/91-devices.yaml", "output"),
    ("config/cumulus/template/99-output", "99-output-eth", "dir"),
    ("config/nvos/template/01-global.yaml", "01-global.yaml", "file"),
    ("config/nvos/template/02-devices_config.csv", "02-devices_config.csv", "file_csv"),
    # p2p-to-validation.py picks the P2P name column by the inventory beside it (owner 2026-10-22).
    ("config/nvos/template/P2P/02-devices_config.csv", "02-devices_config.csv", "file_csv"),
    ("config/nvos/template/99-output-ib_nvl", "99-output-ib_nvl", "dir"),
    ("config/isc-dhcp-server/01-global.yaml", "01-global.yaml", "file"),
    ("config/isc-dhcp-server/02-subnet_config.csv", "02-dhcp-subnet_config.csv", "file"),
    ("config/isc-dhcp-server/02-devices_config.csv", "02-devices_config.csv", "file_csv"),
    ("config/isc-dhcp-server/dhcpd_eth.hosts", "99-output-dhcp/dhcpd_eth.hosts", "output"),
    ("config/isc-dhcp-server/dhcpd_ib.hosts", "99-output-dhcp/dhcpd_ib.hosts", "output"),
    ("config/isc-dhcp-server/dhcpd_nvl.hosts", "99-output-dhcp/dhcpd_nvl.hosts", "output"),
    ("config/isc-dhcp-server/dhcpd.conf", "99-output-dhcp/dhcpd.conf", "output"),
    ("config/isc-dhcp-server/dhcp-release-manifest.json", "99-output-dhcp/dhcp-release-manifest.json", "output"),
    ("backup/02-devices_config.csv", "02-devices_config.csv", "file_csv"),
    ("backup/yaml-backup", "99-output-backup", "dir"),
)
SETUP_WORKSPACE_INPUT_MAPPINGS = (
    ("infra/01-global.yaml", "01-global.yaml", "file"),
    ("infra/02-devices_config.csv", "02-devices_config.csv", "file_csv"),
    ("infra/logs", "99-output-infra", "dir"),
    ("monitor/01-global.yaml", "01-global.yaml", "file"),
    ("infiniband/01-global.yaml", "01-global.yaml", "file"),
    ("infiniband/bringup/xdr-upgrade/01-global.yaml", "01-global.yaml", "file"),
)


def managed_infra_log_project(log_path: str | os.PathLike[str],
                              projects_root: str | os.PathLike[str]) -> Path | None:
    """Return the owner of an exact, real infra/logs link, spelled under projects_root; None if not managed.

    R-016 §2, §5.2: the link text is the pointer form relpath(<projects_root>/activate-project/
    99-output-infra, its directory).  While DAY0-Prepare/activate-project selects a project (active_project_dir)
    the owner is <projects_root>/<name>: the link's directory, projects_root, the project and its output
    directory must be real directories and the link must reach that output.  Without a pointer (unsetup
    removed it and the fixed link dangles, R-016 Q7) the link is still setup's, so the owner is the pointer
    path <projects_root>/activate-project itself: no project directory, nothing to write into.  An invalid
    pointer, another text or a non-link is not managed: None.
    """
    link = Path(os.path.abspath(log_path))
    projects = Path(os.path.abspath(projects_root))
    pointer = projects / "activate-project"
    try:
        if (not stat.S_ISLNK(link.lstat().st_mode)
                or os.readlink(link) != os.path.relpath(pointer / "99-output-infra", link.parent)):
            return None
        for component in (link.parent, projects):
            if not stat.S_ISDIR(component.lstat().st_mode):
                return None
        active = active_project_dir(projects.parent)
        if active is None:
            return pointer
        project = projects / active.name
        target = project / "99-output-infra"
        for component in (project, target):
            if not stat.S_ISDIR(component.lstat().st_mode):
                return None
        if link.resolve(strict=True) != target.resolve(strict=True):
            return None
        return project
    except (OSError, RuntimeError, ValueError):
        return None


def infra_log_pending_state_names(http_root: str | os.PathLike[str]) -> tuple[str, ...]:
    """Inventory exact private receipt/temp names without opening their leaves.

    The durable receipt and any fsynced atomic temp both fence log writers.
    Near-match user names are not part of this private namespace.
    """
    parent = Path(http_root) / "infra"
    if not stat.S_ISDIR(parent.lstat().st_mode):
        raise ValueError(f"infra parent must be a real directory: {parent}")
    with os.scandir(parent) as children:
        return tuple(sorted(item.name for item in children
                            if item.name == ".logs-migration.json"
                            or item.name.startswith(".logs-migration.")))


@contextmanager
def infra_log_root_lock(http_root: str | os.PathLike[str]):
    """Serialize log-root publication independently of the deployment lock.

    Writers invoked by load do not inherit its workspace lock descriptor, so
    they must never attempt to reacquire that lock.  The lock inode itself is
    private runtime state and cannot be a symlink or a hardlink alias.
    """
    parent = Path(http_root) / "infra"
    if not stat.S_ISDIR(parent.lstat().st_mode):
        raise ValueError(f"infra parent must be a real directory: {parent}")
    path = parent / ".logs.lock"
    flags = os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        descriptor = os.open(path, flags)
    try:
        opened = os.fstat(descriptor)
        named = path.lstat()
        if (not stat.S_ISREG(opened.st_mode) or opened.st_nlink != 1
                or (opened.st_dev, opened.st_ino) != (named.st_dev, named.st_ino)):
            raise ValueError(f"unsafe infra log lock identity: {path}")
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            yield
        finally:
            fcntl.flock(descriptor, fcntl.LOCK_UN)
    finally:
        os.close(descriptor)


# ── G12: the link specification table (R-016 详细设计 v1.1 §3.1, §3.4; v3.1.1 WP-1) ──────────────────
class SetupLinkSpec(NamedTuple):
    """One row of the link specification table: a fixed tree link and what stands behind it.

    path       tree path, repository-relative.
    target     the project's fixed name (base "project"), the tree path this link aliases (base
               "repository"), or the shared http/ path (base "shared").
    kind       "file" | "dir": what the target is.
    role       R-016 §3.4: "required" (project input), "prepared" (setup's preparation step makes the
               target), "optional" (may be absent; dangling is normal) or "publisher" (publisher owned).
    writer     "setup" | "publisher": who writes the link.
    note       free text.
    base       "project" | "repository" | "shared".
    view       the existing constant this row also feeds, so readers keep their names; None for rows that
               only the reconcile engine (v3.1.1 WP-2) creates from this table.
    published  Docker activation binds the link (published_runtime_link_specs; Docker frozen, O5).
    """

    path: str
    target: str
    kind: str
    role: str
    writer: str = "setup"
    note: str = ""
    base: str = "project"
    view: str | None = None
    published: bool = False


# Literal sections the table expands: SETUP_ZTP_MAPPINGS, SETUP_WORKSPACE_INPUT_MAPPINGS (above) and
# ANALYZER_OUTPUT_SPECS are read as syntax by the monitor writer census and test_source_tools_fixture_contract,
# so their rows are written once, there.
ANALYZER_OUTPUT_SPECS = (
    ("monitor/99-output-p2p", "99-output-p2p"),
)
# The collectors' structure: (network, inventory link name, collection output directories...).  Its outputs
# feed SETUP_COLLECTION_LINKS (the worker's evidence walk) and Docker activation; the G14-2 *-status
# directories are therefore a separate table section, never extra outputs here.
NETWORK_MONITOR_SPECS = (
    ("ethernet", "eth.csv", "eth-info", "eth_spx-link", "bcm-info"),
    ("spectrumX", "spx.csv", "spx-info", "spx-link", "minerva-info"),
    # ufm-info / ufm-ibdiagnet: the UFM lane of the same cron.sh (infiniband/monitor/UFM-MONITOR.md).
    ("infiniband", "ib.csv", "ib-info", "ib-link", "ufm-info", "ufm-ibdiagnet"),
    ("nvlink", "nvsw.csv", "nvsw-info", "nvsw-link"),
)
# setup's mapping kinds -> (kind, role).  "file_csv" is the inventory (once --csv-dir's; retired, R-016 Q1).
_SETUP_KIND_COLUMNS = MappingProxyType({
    "file": ("file", "required"), "file_csv": ("file", "required"),
    "output": ("file", "prepared"), "dir": ("dir", "prepared"),
})
_BRINGUP_LOG_NOTE = "R-016 §3.4: only projects that use this bringup tool write here"

# Row order is the publication order Docker activation binds (published rows) and each view's order.
SETUP_LINK_SPECS = (
    *(SetupLinkSpec("ztp/" + name, target, *_SETUP_KIND_COLUMNS[kind], view="ztp")
      for name, target, kind in SETUP_ZTP_MAPPINGS),
    *(SetupLinkSpec(name, target, *_SETUP_KIND_COLUMNS[kind], view="workspace",
                    published=name.startswith("monitor/"))
      for name, target, kind in SETUP_WORKSPACE_INPUT_MAPPINGS),
    # Monitor runtime: the project's inventory, status and collection outputs behind the monitor page.
    SetupLinkSpec("monitor/02-devices_config.csv", "02-devices_config.csv", "file", "required",
                  view="monitor", published=True),
    SetupLinkSpec("ztp/status", "99-output-ztp", "dir", "prepared", view="monitor", published=True),
    SetupLinkSpec("monitor/ztp-status", "ztp/status", "dir", "prepared", base="repository",
                  view="monitor", published=True),
    *(SetupLinkSpec(network + "/monitor/" + name, "99-output-monitor/" + network + "/" + name,
                    "file" if name == "cronjob.log" else "dir", "prepared", view="monitor", published=True)
      for network, _csv, *outputs in NETWORK_MONITOR_SPECS for name in (*outputs, "cronjob.log")),
    *(SetupLinkSpec("monitor/" + network, "99-output-monitor/" + network, "dir", "prepared",
                    view="monitor", published=True)
      for network, *_rest in NETWORK_MONITOR_SPECS),
    SetupLinkSpec("infiniband/monitor/01-global.yaml", "infiniband/01-global.yaml", "file", "required",
                  note="the UFM lane reads servers.ufm.vip (UFM-MONITOR.md 14.3)", base="repository",
                  view="monitor", published=True),
    SetupLinkSpec("infiniband/monitor/99-output-p2p", "99-output-p2p", "dir", "prepared",
                  view="monitor", published=True),
    SetupLinkSpec("monitor/99-output-monitor", "99-output-monitor", "dir", "prepared",
                  note="REQ7: the issue tracker's prepared data and log (owner 2026-10-23)",
                  view="monitor", published=True),
    # Network inventories, and the collectors' aliases of them.  R-016 §10.2 (decision E, owner 2026-11-04):
    *(SetupLinkSpec(network + "/" + csv, csv, "file",
                    "required", view="network-csv", published=True)
      for network, csv, *_outputs in NETWORK_MONITOR_SPECS),
    *(SetupLinkSpec(network + "/monitor/" + csv, csv, "file", "required", base="project",
                    view="network-inventory", published=True)
      for network, csv, *_outputs in NETWORK_MONITOR_SPECS),
    SetupLinkSpec("infiniband/bringup/xdr-upgrade/ib.csv", "ib.csv", "file", "required",
                  note="IBSW 2.25: upgrade.py reads ib.csv beside itself", base="project",
                  view="network-inventory", published=True),
    # Topology analyzers: report directory, collected input.
    *(SetupLinkSpec(name, target, "dir", "prepared", view="analyzer-output",
                    published=True)
      for name, target in ANALYZER_OUTPUT_SPECS),
    SetupLinkSpec("ztp/config/cumulus/template/P2P/eth-info", "99-output-monitor/ethernet/eth-info", "dir",
                  "prepared", view="analyzer-input"),
    SetupLinkSpec("ztp/config/nvos/template/P2P/ib-info", "99-output-monitor/infiniband/ib-info", "dir",
                  "prepared", view="analyzer-input"),
    # P2P: every consumer reads the fixed name p2p.xlsx (the first is Docker's P2P input); both converters
    # share one output directory; the AIR json exists only in AIR projects.
    # Legacy rule names belong to the selected operator project, never to
    # immutable image source. Setup recreates them; transport carries seeds
    # and selected project rules, not the outgoing host's active pointer.
    *(SetupLinkSpec(f"ztp/config/{family}/template/P2P/{name}", "p2p-rules/" + name,
                    "file", "prepared")
      for family, names in (
          ("cumulus", ("01-inventory.log", "02-port-mapping.log", "03-splitter.log",
                       "lldpq-template.dot", "air-template-no-oob.json", "air-template.json")),
          ("nvos", ("01-inventory.log", "02-port-mapping.log", "03-splitter.log")),
      ) for name in names),
    # Project initialization copies the workbook; never create an empty workbook with 'prepared'.
    SetupLinkSpec("ztp/config/nvos/template/P2P/cvt-template.xlsx", "p2p-rules/cvt-template.xlsx",
                  "file", "required"),
    SetupLinkSpec("ztp/config/cumulus/template/P2P/p2p.xlsx", "p2p.xlsx", "file", "required", view="p2p-input"),
    SetupLinkSpec("ztp/config/nvos/template/P2P/p2p.xlsx", "p2p.xlsx", "file", "required", view="p2p-input"),
    SetupLinkSpec("ethernet/p2p.xlsx", "p2p.xlsx", "file", "required", view="p2p-input"),
    SetupLinkSpec("infiniband/p2p.xlsx", "p2p.xlsx", "file", "required", view="p2p-input"),
    SetupLinkSpec("nvlink/p2p.xlsx", "p2p.xlsx", "file", "required", view="p2p-input"),
    SetupLinkSpec("ztp/config/cumulus/template/P2P/output-p2p", "99-output-p2p", "dir", "prepared",
                  view="p2p-output"),
    SetupLinkSpec("ztp/config/nvos/template/P2P/output-p2p", "99-output-p2p", "dir", "prepared",
                  view="p2p-output"),
    SetupLinkSpec("ztp/config/isc-dhcp-server/p2p-air.json", "99-output-p2p/p2p-air.json", "file", "optional",
                  note="R-016 §3.4: AIR projects only", view="p2p-air"),
    # InfiniBand bringup tools: project log directories, and the inputs ufm-setup-upgrade reads beside itself.
    *(SetupLinkSpec("infiniband/bringup/" + tool + "/" + name, "99-output-ib_nvl/bringup/" + name, "dir",
                    "optional", note=_BRINGUP_LOG_NOTE, view="bringup-output")
      for tool, name in (("ndr", "ndr-upgrade-logs"),
                         ("xdr-initial-setup", "xdr-initial-setup-logs"),
                         ("xdr-upgrade", "xdr-upgrade-logs"),
                         ("ufm-setup-upgrade", "ufm-setup-upgrade-logs"))),
    SetupLinkSpec("infiniband/bringup/ufm-setup-upgrade/ib.csv", "ib.csv", "file", "required",
                  base="project", view="bringup-input"),
    SetupLinkSpec("infiniband/bringup/ufm-setup-upgrade/p2p.xlsx", "infiniband/p2p.xlsx", "file", "required",
                  base="repository", view="bringup-input"),
    SetupLinkSpec("infiniband/bringup/xdr-initial-setup/latest_yaml", "ztp/config/nvos/latest_yaml", "dir",
                  "optional", writer="setup", base="repository"),
    # Publisher-owned pointers to the latest complete release (R-016 §3.4).
    SetupLinkSpec("ztp/config/cumulus/latest_yaml", "ztp/config/cumulus/template/99-output/latest", "dir",
                  "publisher", writer="publisher", base="repository", view="latest-yaml"),
    SetupLinkSpec("ztp/config/nvos/latest_yaml", "ztp/config/nvos/template/99-output-ib_nvl/latest", "dir",
                  "publisher", writer="publisher", base="repository", view="latest-yaml"),
    # v3.1.1 WP-1 rows.  No legacy view: the reconcile engine (WP-2) creates them from this table.
    SetupLinkSpec("ethernet/01-global.yaml", "01-global.yaml", "file", "required",
                  note="R-016 第 9 条 structure alignment (owner 2026-11-04)"),
    SetupLinkSpec("nvlink/01-global.yaml", "01-global.yaml", "file", "required",
                  note="R-016 第 9 条 structure alignment (owner 2026-11-04)"),
    SetupLinkSpec("ethernet/monitor/01-global.yaml", "ethernet/01-global.yaml", "file", "required",
                  note="R-016 第 9 条 structure alignment (owner 2026-11-04)", base="repository"),
    SetupLinkSpec("nvlink/monitor/01-global.yaml", "nvlink/01-global.yaml", "file", "required",
                  note="R-016 第 9 条 structure alignment (owner 2026-11-04)", base="repository"),
    SetupLinkSpec("ethernet/monitor/99-output-p2p", "99-output-p2p", "dir", "prepared",
                  note="R-016 第 9 条 structure alignment (owner 2026-11-04)"),
    SetupLinkSpec("nvlink/monitor/99-output-p2p", "99-output-p2p", "dir", "prepared",
                  note="R-016 第 9 条 structure alignment (owner 2026-11-04)"),
    SetupLinkSpec("ethernet/02-devices_config.csv", "02-devices_config.csv", "file", "required",
                  note="R-016 2026-11-05: <network>.csv is compared with it"),
    SetupLinkSpec("infiniband/02-devices_config.csv", "02-devices_config.csv", "file", "required",
                  note="R-016 2026-11-05: <network>.csv is compared with it"),
    SetupLinkSpec("nvlink/02-devices_config.csv", "02-devices_config.csv", "file", "required",
                  note="R-016 2026-11-05: <network>.csv is compared with it"),
    SetupLinkSpec("ethernet/monitor/04-device-aliases.csv", "04-device-aliases.csv", "file", "optional",
                  note="G14-1 alias table; may not exist (R-018, I-033)"),
    SetupLinkSpec("infiniband/monitor/04-device-aliases.csv", "04-device-aliases.csv", "file", "optional",
                  note="G14-1 alias table; may not exist (R-018, I-033)"),
    SetupLinkSpec("nvlink/monitor/04-device-aliases.csv", "04-device-aliases.csv", "file", "optional",
                  note="G14-1 alias table; may not exist (R-018, I-033)"),
    SetupLinkSpec("ethernet/monitor/bcm.csv", "bcm.csv", "file", "required", view="network-inventory", published=True),
    SetupLinkSpec("spectrumX/monitor/minerva.csv", "minerva.csv", "file", "required", view="network-inventory", published=True),
    SetupLinkSpec("spectrumX/02-devices_config.csv", "02-devices_config.csv", "file", "required"),
    SetupLinkSpec("spectrumX/p2p.xlsx", "p2p.xlsx", "file", "required", view="p2p-input"),
    SetupLinkSpec("spectrumX/01-global.yaml", "01-global.yaml", "file", "required"),
    SetupLinkSpec("spectrumX/monitor/01-global.yaml", "01-global.yaml", "file", "required"),
    SetupLinkSpec("spectrumX/monitor/99-output-p2p", "99-output-p2p", "dir", "prepared"),
    SetupLinkSpec("spectrumX/monitor/04-device-aliases.csv", "04-device-aliases.csv", "file", "optional"),
    SetupLinkSpec("ethernet/monitor/bcm-status", "99-output-monitor/ethernet/bcm-status", "dir", "prepared"),
    SetupLinkSpec("spectrumX/monitor/spx-status", "99-output-monitor/spectrumX/spx-status", "dir", "prepared"),
    SetupLinkSpec("spectrumX/monitor/minerva-status", "99-output-monitor/spectrumX/minerva-status", "dir", "prepared"),
    SetupLinkSpec("ethernet/monitor/eth-status", "99-output-monitor/ethernet/eth-status", "dir", "prepared",
                  note="G14-2 status directory"),
    SetupLinkSpec("infiniband/monitor/ib-status", "99-output-monitor/infiniband/ib-status", "dir", "prepared",
                  note="G14-2 status directory"),
    SetupLinkSpec("infiniband/monitor/ufm-status", "99-output-monitor/infiniband/ufm-status", "dir",
                  "prepared", note="G14-2 status directory"),
    SetupLinkSpec("nvlink/monitor/nvsw-status", "99-output-monitor/nvlink/nvsw-status", "dir", "prepared",
                  note="G14-2 status directory"),
    SetupLinkSpec("infiniband/bringup/99-output-bringup", "99-output-bringup", "dir", "prepared",
                  note="BU0.5 bringup state (O3 ①, owner 2026-11-07)"),
    SetupLinkSpec("infiniband/bringup/xdr-initial-setup/ib.csv", "ib.csv", "file", "required",
                  note="initial-setup.py reads it beside itself (O2, owner 2026-11-07)", base="project"),
    SetupLinkSpec("infiniband/bringup/xdr-initial-setup/p2p.xlsx", "infiniband/p2p.xlsx", "file", "required",
                  note="initial-setup.py reads it beside itself (O2, owner 2026-11-07)", base="repository"),
)
# Project-independent shared links (I-024): setup links http/image here; never a project row.
SHARED_LINK_SPECS = (
    SetupLinkSpec("ztp/image/*/*.bin", "image/*.bin", "file", "optional", base="shared",
                  note="one link per shared image, platform from its name (01-a-setup.py::_image_platform)"),
    SetupLinkSpec("infiniband/bringup/ufm-setup-upgrade/image", "image", "dir", "optional", base="shared",
                  note="ha-post-config finds *.lic here; setup skips it without http/image"),
)
# The four real public-key directories; each holds one link per project key (R-016 §3.2, owner 2026-11-04).
PUBLICKEY_DIRECTORIES = (
    "ztp/config/publickey", "ethernet/publickey", "spectrumX/publickey", "infiniband/publickey", "nvlink/publickey",
)
# Git-tracked bridges beside bringup tools: not setup output (R-016 §3.1), yet packaging and sync keep
# excluding them as the removed STATIC_SETUP_MANAGED_LINKS did.
TRACKED_SETUP_BRIDGES = (
    "infiniband/bringup/xdr-initial-setup/01-global.yaml", "infiniband/bringup/xdr-initial-setup/publickey",
    "infiniband/bringup/ufm-setup-upgrade/01-global.yaml", "infiniband/bringup/ufm-setup-upgrade/publickey",
)
# Links setups before v3.1.1 made that the table no longer has: R-013 removed monitor/99-output-ufm (WP-8 待决 1,
# settled by http dev 2026-11-08).  unsetup removes the leftover link; tar and sync never carry it.
RETIRED_SETUP_LINKS = (
    "monitor/99-output-ufm",
    "ethernet/monitor/spx-link",
    "tools/lldp-analyze-tool/99-output-p2p",
    "tools/lldp-analyze-tool/99-output-monitor",
    "tools/ibdiagnet-analyze-tool/99-output-p2p",
)

# Helper collection creates these workstation-local links, not setup.
HELPER_INFO_RUNTIME_LINKS = frozenset({
    "ethernet/monitor/99-output-info",
    "infiniband/monitor/99-output-info",
    "nvlink/monitor/99-output-info",
})


def setup_dynamic_link_patterns() -> tuple[str, ...]:
    """Glob patterns of setup links whose names vary with the project: one link per public key in each
    public-key directory, and the optimize sample links."""
    return (*(directory + "/*.pub" for directory in PUBLICKEY_DIRECTORIES), "ztp/optimize/*-sample/*")


_SETUP_LINK_ROWS = MappingProxyType({row.path: row for row in SETUP_LINK_SPECS})


def _project_target(row: SetupLinkSpec) -> str:
    """Follow repository aliases to the project's fixed name."""
    while row.base == "repository":
        row = _SETUP_LINK_ROWS[row.target]
    return row.target


# The names readers already import, derived from the table.
P2P_INPUT_PATHS = tuple(row.path for row in SETUP_LINK_SPECS if row.view == "p2p-input")
P2P_OUTPUT_PATHS = tuple(row.path for row in SETUP_LINK_SPECS if row.view == "p2p-output")
P2P_AIR_PATH = next(row.path for row in SETUP_LINK_SPECS if row.view == "p2p-air")
BRINGUP_OUTPUT_SPECS = tuple((row.path, row.target) for row in SETUP_LINK_SPECS if row.view == "bringup-output")
# (tool input link, repository alias it points at, project file behind the alias).  The deployment
# tool reads only its own directory; setup binds it to the active inventory and P2P aliases.
BRINGUP_INPUT_SPECS = tuple((row.path, row.target, _project_target(row))
                            for row in SETUP_LINK_SPECS if row.view == "bringup-input")
# Tool links to the shared http/image directory; image builds deny the whole infiniband/bringup subtree.
BRINGUP_IMAGE_LINKS = tuple(row.path for row in SHARED_LINK_SPECS if row.path.startswith("infiniband/bringup/"))
ANALYZER_INPUT_SPECS = tuple((row.path, row.target) for row in SETUP_LINK_SPECS if row.view == "analyzer-input")
NETWORK_CSV_MAPPINGS = tuple((row.path, row.target) for row in SETUP_LINK_SPECS if row.view == "network-csv")
NETWORK_INVENTORY_LINKS = tuple((row.path, row.target)
                                for row in SETUP_LINK_SPECS if row.view == "network-inventory")
# (repository name, project target, optional repository-internal alias target).
MONITOR_RUNTIME_MAPPINGS = tuple(
    (row.path, _project_target(row), row.target if row.base == "repository" else None)
    for row in SETUP_LINK_SPECS if row.view == "monitor"
)
SETUP_COLLECTION_LINKS = {
    network + "/monitor/" + output: (network, output)
    for network, _csv, *outputs in NETWORK_MONITOR_SPECS for output in outputs
}


def setup_collection_link_hop(root: str | os.PathLike[str], path: str | os.PathLike[str]) -> bool:
    """Whether evidence readers may walk ``path``: one of setup's collection output links.

    cron.sh writes its archives below <network>/monitor/<output>, which setup links through the pointer
    (R-016 §2) to ../../DAY0-Prepare/activate-project/99-output-monitor/<network>/<output>.  Only that
    exact link text is walkable, and only into the project the pointer selects (R-016 §5.2: resolve the
    pointer first, then check the real project directory): DAY0-Prepare, the project and every directory
    down to <output> must be real.  The evidence bytes stay bound by sha256 (R0, 2026-10-23: without this
    every worker slot failed v2 publication on a real management server).

    False for any other path or link text, and for a symlink on the way inside the project.  When the
    link is setup's but cannot be walked -- no active project, an invalid pointer, or the output directory
    missing in the active project -- ValueError names the reason (v3.1.1 WP-9: a dangling link used to be
    reported as "traverses a symlink").
    """
    root, path = Path(root), Path(path)
    try:
        relative = path.relative_to(root).as_posix()
    except ValueError:
        return False
    if relative not in SETUP_COLLECTION_LINKS or not path.is_symlink():
        return False
    target = _SETUP_LINK_ROWS[relative].target
    if os.readlink(path) != pointer_link_target(relative, target):
        return False
    project = active_project_dir(root)
    if project is None:
        raise ValueError(f"collection output link {relative}: no active project "
                         f"({ACTIVE_PROJECT_POINTER} is missing)")
    current = root
    for part in ("DAY0-Prepare", project.name, *PurePosixPath(target).parts):
        current = current / part
        if current.is_symlink():
            return False
        if not current.is_dir():
            raise ValueError(f"collection output link {relative} is dangling: "
                             f"{current.relative_to(root).as_posix()} is not a directory")
    return True


LATEST_YAML_SPECS = tuple((row.path.split("/")[2], row.target.split("/")[4])
                          for row in SETUP_LINK_SPECS if row.view == "latest-yaml")
PUBLISHED_RUNTIME_FILE_PATHS = (
    "ztp/ztp-bootstrap_oob.sh", "ztp/ztp-bootstrap_oobofoob.sh", "ztp/ztp.json",
)
# R-016: preserve legacy names and per-call eligibility hook.
ACTIVE_PROJECT_POINTER = _project_pointer.ACTIVE_PROJECT_POINTER
ACTIVE_PROJECT_EXCLUDED_NAMES = _project_pointer.ACTIVE_PROJECT_EXCLUDED_NAMES
ActiveProjectPointerError = _project_pointer.ActiveProjectPointerError


def active_project_dir(http_root: str | os.PathLike[str]) -> Path | None:
    """Resolve the complete pointer with the legacy module\'s current eligibility hook."""
    return _project_pointer._active_project_dir(http_root, require_project_eligible)


def _runtime_relative_target(name, project_target, repository_target=None):
    target = repository_target or "DAY0-Prepare/{project}/" + project_target
    return posixpath.relpath(target, posixpath.dirname(name))


def _direct_link_text(row: SetupLinkSpec) -> str:
    if row.base == "repository":
        return _runtime_relative_target(row.path, None, row.target)
    return _runtime_relative_target(row.path, row.target)


def published_runtime_link_specs():
    """Activation's live publication contract: the table's published rows, in table order.

    The text stays the direct ../DAY0-Prepare/{project}/... form until Docker activation reads
    pointer_link_specs() (v3.1.1 WP-9c, O5); setup writes the pointer form since WP-3.
    """
    return tuple((row.path, _direct_link_text(row), _project_target(row))
                 for row in SETUP_LINK_SPECS if row.published)


def runtime_link_specs():
    """Every table row with its direct target template; no image selector input.

    Shared links, dynamic key/image names and project-internal pointers live under fully denied
    families; the fixed outer latest_yaml pointer is a row.  The P2P input/AIR targets are the fixed
    names p2p.xlsx and p2p-air.json.  The text stays direct for the readers that still compare it (v3.1.1
    WP-9); setup writes pointer_link_specs() since WP-3.
    """
    return tuple(sorted((row.path, _direct_link_text(row)) for row in SETUP_LINK_SPECS))


def pointer_link_target(link_path: str, project_name: str) -> str:
    """R-016 §2 canonical text of a tree link to a project file: relpath through the pointer."""
    return posixpath.relpath(ACTIVE_PROJECT_POINTER + "/" + project_name, posixpath.dirname(link_path))


def pointer_link_specs() -> tuple[tuple[str, str], ...]:
    """(tree path, canonical link text) of every table row (R-016 §2, the same for native and Docker).

    Project rows go through DAY0-Prepare/activate-project; repository aliases keep their text.  Setup
    writes these since v3.1.1 WP-3 (01-a-setup.py::_spec_link_text); the readers and Docker follow in WP-9.
    """
    return tuple((row.path, pointer_link_target(row.path, row.target) if row.base == "project"
                  else _direct_link_text(row))
                 for row in SETUP_LINK_SPECS)


class MacStringSafeLoader(yaml.SafeLoader):
    """SafeLoader variant that keeps exact colon-form MACs as strings."""


# YAML 1.1 resolves an all-numeric colon-form MAC as a sexagesimal integer.
# Copy before adding the exact MAC resolver so importing this module never
# changes ``yaml.safe_load`` or another consumer's loader behavior.
MacStringSafeLoader.yaml_implicit_resolvers = copy.deepcopy(
    yaml.SafeLoader.yaml_implicit_resolvers
)
for _first_mac_character in "0123456789abcdefABCDEF":
    MacStringSafeLoader.yaml_implicit_resolvers.setdefault(
        _first_mac_character, [],
    ).insert(
        0,
        (yaml.resolver.BaseResolver.DEFAULT_SCALAR_TAG, _MAC_ADDRESS),
    )


def safe_load_yaml_preserving_mac(stream):
    """Safely load one YAML document while preserving MAC-shaped scalars."""
    return yaml.load(stream, Loader=MacStringSafeLoader)


def safe_load_all_yaml_preserving_mac(stream):
    """Safely load YAML documents while preserving MAC-shaped scalars."""
    return yaml.load_all(stream, Loader=MacStringSafeLoader)


class GlobalSafeLoader(yaml.SafeLoader):
    """Plain SafeLoader semantics with recursive duplicate-key refusal."""


def _construct_unique_global_mapping(loader, node, deep=False):
    seen = set()
    for key_node, _value_node in node.value:
        # SafeLoader resolves YAML merge keys before constructing the final
        # mapping.  They are composition directives, not literal mapping keys;
        # keep their standard override semantics while checking every mapping
        # that supplies the merged values through this same constructor.
        if key_node.tag == "tag:yaml.org,2002:merge":
            continue
        key = loader.construct_object(key_node, deep=deep)
        try:
            duplicate = key in seen
        except TypeError as exc:
            raise ValueError("global YAML mapping key must be hashable") from exc
        if duplicate:
            raise ValueError(f"global YAML duplicate mapping key: {key!r}")
        seen.add(key)
    return yaml.SafeLoader.construct_mapping(loader, node, deep=deep)


GlobalSafeLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    _construct_unique_global_mapping,
)


def safe_load_global_yaml(stream):
    """Match ``yaml.safe_load`` except recursively rejecting duplicate keys."""
    return yaml.load(stream, Loader=GlobalSafeLoader)

DEVICE_BASE_COLUMNS = (
    "hostname", "type", "template", "eth0_ip", "netmask", "eth0_gw",
    "eth0_mac", "eth1_ip", "netmask", "eth1_gw", "eth1_mac", "lo_ip",
)
DISAMBIGUATED_BASE_COLUMNS = (
    "hostname", "type", "template", "eth0_ip", "eth0_netmask", "eth0_gw",
    "eth0_mac", "eth1_ip", "eth1_netmask", "eth1_gw", "eth1_mac", "lo_ip",
)
V1_VLAN_INDEX_NAMES = (
    "vrf_default", "vlan_id", "svi_ip", "svi_netmask", "vrr_ip", "vrr_mac",
    "vlan_ports",
)
DEVICE_FIXED_COLUMNS = (
    "bgp_asn", "bgp_ports", "bond_ports", "bond_type", "bond_mac",
    "peerlink_ports", "vrl",
)
DEVICE_V1_VLAN_COLUMNS = (
    "vrf_default", "vlan_id", "svi_ip", "netmask", "vrr_ip", "vrr_mac",
    "vlan_ports",
)
DEVICE_V1_EVPN_COLUMNS = (
    "evpn_vrf", "evpn_l3vni", "evpn_l3vlan", "dhcp_relay",
    "evpn_l2vni", "evpn_l2vlan", "svi_ip", "netmask", "vrr_ip",
    "vrr_mac", "vlan_ports",
)
DEVICE_V2_VLAN_COLUMNS = ("vlan_id", "svi_ip", "netmask", "vlan_ports")
DEVICE_V2_EVPN_COLUMNS = (
    "evpn_vrf", "evpn_l3vni", "evpn_l3vlan", "dhcp_relay",
    "evpn_l2vni", "evpn_l2vlan", "svi_ip", "netmask", "vlan_ports",
)
DEVICE_SOURCE_METADATA_COLUMNS = (
    "source_yaml_b64", "source_yaml_sha256", "source_fields_sha256",
)
DEVICE_CONFIG_METHOD_TYPES = {
    "ztp": frozenset({"eth", "eth_spx", "spx", "spx_leaf", "spx_spine", "ib", "nvl", "air"}),
    "initial-setup": frozenset({"ib"}),
    "deploy_infra": frozenset({"server", "server_mgmt"}),
}
DEVICE_DEFAULT_CONFIG_METHODS = {
    "eth": "ztp", "eth_spx": "ztp", "spx": "ztp", "spx_leaf": "ztp", "spx_spine": "ztp", "air": "ztp",
    "ib": "ztp", "nvl": "ztp", "server": "deploy_infra",
    "server_mgmt": "deploy_infra",
}


def validate_device_config_method(kind: str, method: str) -> str:
    """Reject a declared method without an audited device-family executor."""
    normalized = str(method or "").strip().casefold()
    device_kind = str(kind or "").strip().casefold()
    if device_kind not in DEVICE_CONFIG_METHOD_TYPES.get(normalized, ()):
        raise ValueError(
            f"type={device_kind} config_method={normalized!r} 无已绑定兼容执行者"
        )
    return normalized


def resolve_device_config_method(kind: str, declared: str | None = None) -> str:
    """Materialize a legacy family default, then check its executor binding.

    An explicitly present but empty value is not a request for a default.
    eth_jump is transport rather than a configurable device.
    """
    device_kind = str(kind or "").strip().casefold()
    method = DEVICE_DEFAULT_CONFIG_METHODS.get(device_kind) if declared is None else declared
    return validate_device_config_method(device_kind, method)


@dataclass(frozen=True)
class DeviceCsvLayout:
    """Validated column offsets for one devices_config schema."""

    schema_version: int
    vlan_group_starts: tuple[int, ...]
    fixed_start: int
    evpn_group_starts: tuple[int, ...]
    metadata_start: int
    fixed_columns: tuple[str, ...] = DEVICE_FIXED_COLUMNS
    config_method_index: int | None = None
    sn_index: int | None = None
    extension_start: int | None = None
    extension_indices: Mapping[str, int] = field(
        default_factory=lambda: MappingProxyType({}), compare=False,
    )
    base_indices: Mapping[str, int] = field(
        default_factory=lambda: MappingProxyType({}), compare=False,
    )
    v1_vlan_indices: Mapping[str, int] = field(
        default_factory=lambda: MappingProxyType({}), compare=False,
    )
    _fixed_index_map: Mapping[str, int] = field(
        default_factory=lambda: MappingProxyType({}), compare=False, repr=False,
    )
    has_source_metadata: bool = field(default=False, compare=False)

    def __post_init__(self) -> None:
        if not self.base_indices:
            object.__setattr__(
                self,
                "base_indices",
                MappingProxyType({
                    name: idx for idx, name in enumerate(DISAMBIGUATED_BASE_COLUMNS)
                }),
            )

    @property
    def fixed_indices(self) -> dict[str, int]:
        if self._fixed_index_map:
            return dict(self._fixed_index_map)
        return {
            name: self.fixed_start + offset
            for offset, name in enumerate(self.fixed_columns)
        }

    def canonical_col_index(self, name: str) -> int | None:
        key = str(name or "").strip().casefold()
        if key == "netmask":
            raise ValueError(
                "列名 'netmask' 存在重复歧义；请显式指定 'eth0_netmask' 或 'eth1_netmask'"
            )
        if key in self.base_indices:
            return self.base_indices[key]
        fmap = self.fixed_indices
        if key in fmap:
            return fmap[key]
        if key in self.extension_indices:
            return self.extension_indices[key]
        if key in self.v1_vlan_indices:
            return self.v1_vlan_indices[key]
        return None

    def project_base_row(self, row: Iterable[str]) -> list[str]:
        cells = list(row)
        return [
            str(cells[self.base_indices[name]])
            if name in self.base_indices and self.base_indices[name] < len(cells)
            else ""
            for name in DISAMBIGUATED_BASE_COLUMNS
        ]


def project_row_to_canonical_base(
    row: Iterable[str],
    layout: DeviceCsvLayout | Mapping[str, int],
) -> list[str]:
    """Project a physical CSV row into the 12 canonical base columns."""
    if isinstance(layout, DeviceCsvLayout):
        return layout.project_base_row(row)
    cells = list(row)
    return [
        str(cells[layout[name]])
        if name in layout and layout[name] < len(cells)
        else ""
        for name in DISAMBIGUATED_BASE_COLUMNS
    ]

def detect_global_schema_version(data: object) -> int:
    """Return the explicit project schema, defaulting only a missing key to v1.

    ``None`` is deliberately not treated like a missing key.  A present key is
    an operator decision and therefore must be an exact supported integer;
    booleans are rejected even though ``bool`` is a Python ``int`` subclass.
    """
    if not isinstance(data, dict):
        raise ValueError("global YAML 顶层必须是 mapping")
    if "schema_version" not in data:
        return GLOBAL_SCHEMA_VERSION
    value = data["schema_version"]
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("global.yaml 的 schema_version 必须是整数 1 或 2")
    if value not in SUPPORTED_GLOBAL_SCHEMA_VERSIONS:
        raise ValueError(
            f"不支持的 global schema_version={value}；当前支持 1 和 2"
        )
    return value


def validate_cumulus_dns_domain(eth_config: object) -> str | None:
    """Validate an explicitly configured Cumulus DNS domain without coercion."""
    if not isinstance(eth_config, dict):
        return None
    system = eth_config.get("system")
    if not isinstance(system, dict):
        return None
    dns = system.get("dns")
    if not isinstance(dns, dict) or "domain" not in dns:
        return None
    value = dns["domain"]
    if not isinstance(value, str) or not value.strip():
        raise ValueError(
            "switches.eth.system.dns.domain 必须是非空字符串"
        )
    return value.strip()


def extract_spreadsheet_id(
    value: object,
    *,
    field: str = f"{_ISSUE_TRACKER_PATH}.spreadsheet_id",
) -> str:
    """Validate a raw Google Spreadsheet ID or extract it from a canonical Google Sheets URL."""
    if not isinstance(value, str):
        raise ValueError(
            f"{field} must fullmatch [A-Za-z0-9_-]{{20,}} or https://docs.google.com/spreadsheets/d/<ID>/..."
        )
    if _ISSUE_TRACKER_SPREADSHEET_ID.fullmatch(value) is not None:
        return value
    match = _ISSUE_TRACKER_URL_RE.fullmatch(value)
    if match is not None:
        return match.group(1)
    raise ValueError(
        f"{field} must fullmatch [A-Za-z0-9_-]{{20,}} or https://docs.google.com/spreadsheets/d/<ID>/..."
    )


def validate_google_proxy_url(
    value: object,
    *,
    field: str = f"{_ISSUE_TRACKER_PATH}.google_proxy",
) -> str:
    """Validate optional `http://`, `https://`, `socks5://`, or `socks5h://` Google proxy URL."""
    if not isinstance(value, str) or not value or value != value.strip():
        raise ValueError(f"{field} must be a non-empty proxy URL string without surrounding spaces")
    if re.search(r"[\s\x00-\x1f\x7f]", value):
        raise ValueError(f"{field} must not contain whitespace or control characters")
    parsed = urllib.parse.urlsplit(value)
    scheme = parsed.scheme.casefold()
    if scheme not in {"http", "https", "socks5", "socks5h"}:
        raise ValueError(f"{field} scheme must be http, https, socks5, or socks5h")
    if not parsed.hostname:
        raise ValueError(f"{field} must specify a valid proxy hostname or IP")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"{field} has invalid port") from exc
    if port is not None and not 1 <= port <= 65535:
        raise ValueError(f"{field} port must be between 1 and 65535")
    if parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
        raise ValueError(f"{field} must not contain path, query, or fragment components")
    return value


def redact_proxy_url(url: str | None) -> str | None:
    """Mask proxy credentials (`scheme://***@host:port`) before logging or status display."""
    if url is None or not url:
        return url
    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError:
        return "<redacted-proxy>"
    if parsed.username is None and parsed.password is None:
        return url
    host = parsed.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    try:
        port_suffix = f":{parsed.port}" if parsed.port is not None else ""
    except ValueError:
        port_suffix = ""
    netloc = f"***@{host}{port_suffix}"
    return urllib.parse.urlunsplit((parsed.scheme, netloc, parsed.path, "", ""))


def _validate_non_local_web_endpoint(
    value: object,
    *,
    field: str,
    allowed_schemes: frozenset[str],
    allow_credentials: bool = False,
) -> str:
    if not isinstance(value, str) or not value or value != value.strip():
        raise ValueError(f"{field} must be a non-empty URL string")
    if re.search(r"[\s\x00-\x1f\x7f<>\"']", value):
        raise ValueError(f"{field} contains unsafe whitespace, control, or quote characters")
    parsed = urllib.parse.urlsplit(value)
    scheme = parsed.scheme.casefold()
    if scheme not in allowed_schemes:
        raise ValueError(f"{field} scheme must be one of {sorted(allowed_schemes)}")
    if not allow_credentials and (parsed.username is not None or parsed.password is not None):
        raise ValueError(f"{field} must not embed credentials in URL")
    host = (parsed.hostname or "").strip().rstrip(".").casefold()
    if not host:
        raise ValueError(f"{field} must contain a valid host")
    if host == "localhost" or host.endswith(".localhost") or host == "localhost.localdomain":
        raise ValueError(f"{field} must use a deployment-reachable address, not localhost")
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        ip_obj = None
    if ip_obj is not None and (
        ip_obj.is_loopback or ip_obj.is_unspecified or ip_obj.is_multicast or ip_obj.is_link_local
    ):
        raise ValueError(f"{field} must not use loopback/unspecified/link-local IP {ip_obj}")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"{field} has invalid port") from exc
    if port is not None and not 1 <= port <= 65535:
        raise ValueError(f"{field} port must be between 1 and 65535")
    return value


def validate_fabricstudio_web_url(
    value: object,
    *,
    field: str = "common.mgmt.http.fabricstudio_web_url",
) -> str:
    """Validate optional `common.mgmt.http.fabricstudio_web_url` (`P1`)."""
    return _validate_non_local_web_endpoint(
        value,
        field=field,
        allowed_schemes=frozenset({"http", "https"}),
        allow_credentials=False,
    )


def normalize_fabricstudio_web_url(global_document: object) -> str | None:
    """Read and validate optional `common.mgmt.http.fabricstudio_web_url` from `01-global.yaml`."""
    if not isinstance(global_document, dict):
        raise ValueError("common.mgmt.http.fabricstudio_web_url: global document must be a mapping")
    common = global_document.get("common")
    if not isinstance(common, dict):
        return None
    mgmt = common.get("mgmt")
    if not isinstance(mgmt, dict):
        return None
    http = mgmt.get("http")
    if not isinstance(http, dict) or "fabricstudio_web_url" not in http:
        return None
    return validate_fabricstudio_web_url(http["fabricstudio_web_url"])


def _validate_safe_project_path(
    value: object,
    *,
    field: str,
    allow_absolute: bool = False,
) -> str:
    if not isinstance(value, str) or not value or value != value.strip():
        raise ValueError(f"{field} must be a non-empty path string")
    if "\x00" in value or "\\" in value or re.search(r"[\r\n\x00-\x1f\x7f]", value):
        raise ValueError(f"{field} contains unsafe path characters")
    if value.startswith("/"):
        if not allow_absolute or value == "/":
            raise ValueError(f"{field} must be a relative project path")
        parts = [p for p in value.split("/") if p]
        if not parts or any(p in {".", ".."} for p in parts):
            raise ValueError(f"{field} must not contain dot traversal segments")
        return posixpath.normpath("/" + "/".join(parts))
    parts = value.split("/")
    if any(p in {"", ".", ".."} for p in parts):
        raise ValueError(f"{field} must be a clean relative path without '..' segments")
    return "/".join(parts)


def normalize_yaml_file_block(family: str, raw_block: object) -> dict[str, object]:
    """Validate one `switches[].<family>.yaml-file` mapping (`P1` across `{eth, spx, ib, nvl}`)."""
    fam = str(family or "").strip().casefold()
    if fam not in SWITCH_CONFIG_FAMILIES:
        raise ValueError(f"unsupported switch family for yaml-file: {family!r}")
    field_prefix = f"switches.{fam}.yaml-file"
    default_dir = f"import-configs/{fam}"
    default_input = (
        "fabricstudio/eth-inventory.xlsx"
        if fam == "eth"
        else ("fabricstudio/spx.yaml" if fam == "spx" else None)
    )
    if raw_block is None:
        raise ValueError(f"{field_prefix} must be a mapping when declared")
    if not isinstance(raw_block, dict):
        raise ValueError(f"{field_prefix} must be a mapping")

    allowed_sources = {"built-in", "fabricstudio", "external"} if fam in {"eth", "spx"} else {"built-in", "external"}
    source = raw_block.get("source", "built-in" if fam == "spx" else None)
    if not isinstance(source, str) or source not in allowed_sources:
        raise ValueError(
            f"{field_prefix}.source must be one of {sorted(allowed_sources)} (got {source!r})"
        )

    allowed_keys: set[str] = {"source"}
    if source == "external":
        allowed_keys.add("dir")
    elif source == "fabricstudio":
        allowed_keys.add("input")
        if fam == "eth":
            allowed_keys.update({"site", "cluster_config", "group_contract"})
        elif fam == "spx":
            allowed_keys.add("planes")

    unexpected = set(raw_block) - allowed_keys
    if unexpected:
        names = ", ".join(sorted(repr(k) for k in unexpected))
        raise ValueError(
            f"{field_prefix} (source={source!r}) contains unsupported keys: {names}"
        )

    result: dict[str, object] = {
        "family": fam,
        "presence": "explicit",
        "source": source,
        "dir": None,
        "input": None,
        "site": None,
        "cluster_config": None,
        "group_contract": None,
        "planes": None,
    }
    if source == "external":
        result["dir"] = (
            _validate_safe_project_path(
                raw_block["dir"], field=f"{field_prefix}.dir", allow_absolute=True,
            )
            if "dir" in raw_block
            else default_dir
        )
    elif source == "fabricstudio":
        result["input"] = (
            _validate_safe_project_path(
                raw_block["input"], field=f"{field_prefix}.input", allow_absolute=False,
            )
            if "input" in raw_block
            else default_input
        )
        if fam == "eth":
            if "site" in raw_block:
                site = raw_block["site"]
                if not isinstance(site, str) or not _YAML_FILE_SITE_RE.fullmatch(site):
                    raise ValueError(f"{field_prefix}.site must match [A-Za-z0-9_.-]{{1,80}}")
                result["site"] = site
            if "cluster_config" in raw_block:
                result["cluster_config"] = _validate_safe_project_path(
                    raw_block["cluster_config"],
                    field=f"{field_prefix}.cluster_config",
                    allow_absolute=False,
                )
            if "group_contract" in raw_block:
                result["group_contract"] = _validate_safe_project_path(
                    raw_block["group_contract"],
                    field=f"{field_prefix}.group_contract",
                    allow_absolute=False,
                )
        elif fam == "spx" and "planes" in raw_block:
            planes = raw_block["planes"]
            if not isinstance(planes, list) or not planes:
                raise ValueError(f"{field_prefix}.planes must be a non-empty list of integers >= 0")
            parsed_planes: list[int] = []
            for idx, p in enumerate(planes):
                if isinstance(p, bool) or not isinstance(p, int) or p < 0:
                    raise ValueError(f"{field_prefix}.planes[{idx}] must be an integer >= 0")
                if p in parsed_planes:
                    raise ValueError(f"{field_prefix}.planes contains duplicate plane {p}")
                parsed_planes.append(p)
            result["planes"] = tuple(parsed_planes)

    return result


def normalize_switch_yaml_file_policy(
    global_document: object,
    *,
    family: str | None = None,
) -> dict[str, object]:
    """Validate and normalize `switches[].{eth, spx, ib, nvl}.yaml-file` across a global document."""
    if not isinstance(global_document, dict):
        raise ValueError("switches.yaml-file: global document must be a mapping")
    schema_version = detect_global_schema_version(global_document)
    switches = global_document.get("switches", [])
    if not isinstance(switches, list):
        raise ValueError("global.switches 必须是 list")

    by_family: dict[str, dict[str, object]] = {
        fam: {
            "family": fam,
            "presence": "absent",
            "source": "built-in",
            "dir": None,
            "input": None,
            "site": None,
            "cluster_config": None,
            "group_contract": None,
            "planes": None,
        }
        for fam in YAML_FILE_SWITCH_FAMILIES
    }
    seen: set[str] = set()
    for entry in switches:
        if not isinstance(entry, dict) or len(entry) != 1:
            raise ValueError("global.switches 每项必须只包含一种设备类型")
        fam, cfg = next(iter(entry.items()))
        if fam not in SWITCH_CONFIG_FAMILIES:
            continue
        if fam in seen:
            raise ValueError(f"global.switches 包含重复设备类型：{fam}")
        seen.add(fam)
        if not isinstance(cfg, dict):
            raise ValueError(f"switches.{fam} 必须是 mapping")
        if "yaml-file" in cfg:
            if schema_version != CURRENT_GLOBAL_SCHEMA_VERSION:
                raise ValueError(f"switches.{fam}.yaml-file 仅支持 schema_version: 2")
            by_family[fam] = normalize_yaml_file_block(fam, cfg["yaml-file"])

    if family is not None:
        fam_norm = str(family).strip().casefold()
        if fam_norm not in by_family:
            raise ValueError(f"unsupported switch family: {family!r}")
        return by_family[fam_norm]
    return by_family


def validate_spx_inventory(document, path):
    """Use the same SPX selection in setup and load, including commented inventories."""
    if __package__:
        from . import device_identity
    else:
        import device_identity
    records = (cells for kind, _, _, cells in _iter_csv_records_skipping_comments(
        Path(path).read_text(encoding="utf-8-sig")) if kind == "record")
    header = [col.strip().casefold() for col in next(records, [])]
    rows = []
    for cells in records:
        row = dict(zip(header, cells))
        role = row.get("type", "").strip().casefold()
        if role in device_identity.SPX_TYPES:
            rows.append((row.get("hostname"), row.get("template", "").strip(), role))
    validate_spx_templates(document, rows)


def validate_spx_templates(document, rows):
    """SPX is an independent configuration family, including in monitor-only projects."""
    rows = list(rows)
    if not rows:
        return
    section = next((item["spx"] for item in document.get("switches", ())
                    if isinstance(item, dict) and "spx" in item), None)
    version = section.get("version") if isinstance(section, dict) else None
    if not re.fullmatch(r"[0-9]+([.-])[0-9]+\1[0-9]+", str(version or "").strip()):
        raise ValueError(f"{rows[0][0]}: 必须独立指定有效的 switches.spx.version")
    source = normalize_switch_yaml_file_policy(document, family="spx")["source"]
    for hostname, template, *role in rows:
        if (source == "built-in" or (source == "fabricstudio" and role and role[0] != "spx")) and template != "mini":
            raise ValueError(f"{hostname}: switches.spx.yaml-file.source={source} 要求 template=mini")


def normalize_bcm_policy(global_document: object) -> dict[str, object]:
    """Validate and normalize `common.mgmt.bcm` (`REQ26`)."""
    return _normalize_server_policy(global_document, "bcm", DEFAULT_BCM_CERT, DEFAULT_BCM_KEY)


def normalize_minerva_policy(global_document: object) -> dict[str, object]:
    return _normalize_server_policy(global_document, "minerva", DEFAULT_MINERVA_CERT, DEFAULT_MINERVA_KEY)


def _normalize_server_policy(global_document, service, default_cert, default_key):
    path = "common.mgmt." + service
    if not isinstance(global_document, dict):
        raise ValueError(f"{path}: global document must be a mapping")
    try:
        schema_version = detect_global_schema_version(global_document)
    except ValueError as exc:
        raise ValueError(f"{path}: {exc}") from exc

    common = global_document.get("common")
    if common is not None and not isinstance(common, dict):
        raise ValueError(f"{path}: common must be a mapping")
    mgmt = common.get("mgmt") if isinstance(common, dict) else None
    if mgmt is not None and not isinstance(mgmt, dict):
        raise ValueError(f"{path}: common.mgmt must be a mapping")
    if not isinstance(mgmt, dict) or service not in mgmt:
        return {
            "status": "disabled",
            "presence": "absent",
            "endpoint": None,
            "cert": None,
            "key": None,
            "verify_tls": False,
        }

    if schema_version != CURRENT_GLOBAL_SCHEMA_VERSION:
        raise ValueError(f"{path}: schema v1 documents forbid this block")
    block = mgmt[service]
    if not isinstance(block, dict):
        raise ValueError(f"{path}: block must be a mapping")

    allowed = {"status", "endpoint", "cert", "key", "verify_tls", "timeout"}
    unexpected = set(block) - allowed
    if unexpected:
        names = sorted(repr(k) for k in unexpected)
        raise ValueError(f"{path}: unsupported keys: {names!r}")

    status = block.get("status")
    if not isinstance(status, str) or status not in {"disabled", "enabled"}:
        raise ValueError(f"{path}.status must be exactly disabled or enabled")

    verify_tls = block.get("verify_tls", False)
    if isinstance(verify_tls, bool):
        norm_verify: bool | str = verify_tls
    elif isinstance(verify_tls, str) and _BCM_CERT_FILE_RE.fullmatch(verify_tls):
        norm_verify = verify_tls
    else:
        raise ValueError(
            f"{path}.verify_tls must be a boolean or a .pem/.crt/.cer CA file name in the project directory"
        )

    if "timeout" in block:
        timeout = block["timeout"]
        if isinstance(timeout, bool) or not isinstance(timeout, int) or not 1 <= timeout <= 300:
            raise ValueError(f"{path}.timeout must be an integer from 1 through 300")

    endpoint: str | None = None
    if "endpoint" in block and block["endpoint"] is not None:
        endpoint = _validate_non_local_web_endpoint(
            block["endpoint"],
            field=f"{path}.endpoint",
            allowed_schemes=frozenset({"https"}),
            allow_credentials=False,
        )
    elif status == "enabled":
        raise ValueError(f"{path}.endpoint is required when status is enabled")

    if status == "enabled":
        cert = block.get("cert", default_cert)
        key = block.get("key", default_key)
    else:
        cert = block.get("cert")
        key = block.get("key")

    if cert is not None and (not isinstance(cert, str) or not _BCM_CERT_FILE_RE.fullmatch(cert)):
        raise ValueError(f"{path}.cert must be a .pem/.crt/.cer file name in the project directory")
    if key is not None and (not isinstance(key, str) or not _BCM_KEY_FILE_RE.fullmatch(key)):
        raise ValueError(f"{path}.key must be a .key/.pem file name in the project directory")

    out: dict[str, object] = {
        "status": status,
        "presence": "explicit",
        "endpoint": endpoint,
        "cert": cert,
        "key": key,
        "verify_tls": norm_verify,
    }
    if "timeout" in block:
        out["timeout"] = block["timeout"]
    return out


_EXECUTION_TRACE_PATH = "common.mgmt.execution-trace"
EXECUTION_TRACE_MODES: tuple[str, ...] = ("light", "verbose")
DEFAULT_EXECUTION_TRACE_MAX_MB = 200
MIN_EXECUTION_TRACE_MAX_MB = 10
MAX_EXECUTION_TRACE_MAX_MB = 2048
_EXECUTION_TRACE_BLOCK_KEYS = frozenset({"status", "mode", "dir", "max_mb"})
_FORBIDDEN_TRACE_SYSTEM_PREFIXES = (
    "/bin", "/boot", "/dev", "/etc", "/lib", "/lib64", "/proc", "/sbin",
    "/sys", "/usr", "/var/www",
)
_UFM_SAFE_TOKEN_FILE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_UFM_SAFE_USER_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._@-]{0,63}$")
DEFAULT_UFM_REST_PORT = 8000
DEFAULT_UFM_REST_TIMEOUT_SEC = 15
DEFAULT_UFM_REST_MAX_RESPONSE_BYTES = 16 * 1024 * 1024
DEFAULT_UFM_TELEMETRY_PRIMARY_PORT = 9001
DEFAULT_UFM_TELEMETRY_SECONDARY_PORT = 9002
DEFAULT_UFM_TELEMETRY_PATH = "/csv/xcset/low_freq_debug"
DEFAULT_UFM_TELEMETRY_TIMEOUT_SEC = 20
DEFAULT_UFM_TELEMETRY_MAX_RESPONSE_BYTES = 32 * 1024 * 1024


def _paths_overlap(candidate: Path, protected: Path) -> bool:
    return (
        candidate == protected
        or protected in candidate.parents
        or candidate in protected.parents
    )


def validate_execution_trace_dir(
    value: object,
    *,
    http_root: Path | str | None = None,
    field: str = f"{_EXECUTION_TRACE_PATH}.dir",
) -> str:
    """Validate an explicit execution-trace directory against repo source & Apache Alias boundaries."""
    normalized = _validate_safe_project_path(value, field=field, allow_absolute=True)
    repo_root = (
        Path(http_root).resolve(strict=False)
        if http_root is not None
        else default_http_root().resolve(strict=False)
    )
    candidates = (Path(normalized), Path(normalized).resolve(strict=False))

    apache_public_targets = (
        repo_root / "ztp",
        repo_root / "apps",
        repo_root / "monitor",
        repo_root / "monitor" / "99-output-p2p",
        Path("/var/www"),
        Path("/var/www").resolve(strict=False),
        Path("/usr/lib/cgi-bin"),
    )

    for cand in candidates:
        cand_posix = cand.as_posix()
        for sys_prefix in _FORBIDDEN_TRACE_SYSTEM_PREFIXES:
            sys_path = Path(sys_prefix)
            for sys_variant in (sys_path, sys_path.resolve(strict=False)):
                if cand == sys_variant or sys_variant in cand.parents or cand in sys_variant.parents:
                    if cand != Path("/var") and cand != Path("/private") and cand != Path("/private/var"):
                        raise ValueError(
                            f"{field} overlaps protected system/Apache path {sys_prefix}: {value!r}"
                        )
                    if cand in sys_variant.parents:
                        raise ValueError(
                            f"{field} cannot be an ancestor directory {cand_posix!r}: {value!r}"
                        )

        for pub in apache_public_targets:
            if _paths_overlap(cand, pub):
                raise ValueError(
                    f"{field} overlaps Apache public boundary directory {pub}: {value!r}"
                )

        if cand == repo_root or cand in repo_root.parents:
            raise ValueError(
                f"{field} must not equal or enclose repository root {repo_root}: {value!r}"
            )
        if repo_root in cand.parents:
            rel = cand.relative_to(repo_root)
            allowed_project_trace = (
                len(rel.parts) >= 3
                and rel.parts[0] == "DAY0-Prepare"
                and rel.parts[1] not in ACTIVE_PROJECT_EXCLUDED_NAMES
                and not rel.parts[1].startswith(".")
                and rel.parts[2].startswith("99-output-trace")
            )
            if not allowed_project_trace:
                raise ValueError(
                    f"{field} must not reside inside repository tracked/managed directories ({rel.as_posix()}): {value!r}"
                )

    return normalized


def normalize_execution_trace_policy(
    mgmt_doc: object,
    *,
    http_root: Path | str | None = None,
) -> dict[str, object]:
    """Validate and normalize optional `common.mgmt.execution-trace` (`v3.1.23 ET-1`).

    Accepts a full `01-global.yaml` mapping, a `common.mgmt` mapping, or a direct
    `execution-trace` mapping without mutating the caller's input.
    """
    path = _EXECUTION_TRACE_PATH
    if not isinstance(mgmt_doc, Mapping):
        raise ValueError(f"{path}: document must be a mapping")

    schema_version: int | None = None
    if "schema_version" in mgmt_doc:
        try:
            schema_version = detect_global_schema_version(dict(mgmt_doc))
        except ValueError as exc:
            raise ValueError(f"{path}: {exc}") from exc

    if "common" in mgmt_doc:
        common = mgmt_doc.get("common")
        if common is not None and not isinstance(common, Mapping):
            raise ValueError(f"{path}: common must be a mapping")
        mgmt = common.get("mgmt") if isinstance(common, Mapping) else None
        if mgmt is not None and not isinstance(mgmt, Mapping):
            raise ValueError(f"{path}: common.mgmt must be a mapping")
        block_present = isinstance(mgmt, Mapping) and "execution-trace" in mgmt
        block = mgmt["execution-trace"] if block_present and isinstance(mgmt, Mapping) else None
    elif "execution-trace" in mgmt_doc:
        block_present = True
        block = mgmt_doc["execution-trace"]
    elif (
        bool(set(mgmt_doc) & _EXECUTION_TRACE_BLOCK_KEYS)
        and not (set(mgmt_doc) & {"switches", "servers", "ufm", "http", "dhcp-server", "ztp", "issue-tracker", "bcm"})
    ):
        block_present = True
        block = mgmt_doc
    else:
        block_present = False
        block = None

    if not block_present:
        return {
            "status": "disabled",
            "presence": "absent",
            "mode": "light",
            "dir": None,
            "max_mb": DEFAULT_EXECUTION_TRACE_MAX_MB,
        }

    if schema_version is not None and schema_version != CURRENT_GLOBAL_SCHEMA_VERSION:
        raise ValueError(f"{path}: schema v1 documents forbid this block")
    if not isinstance(block, Mapping):
        raise ValueError(f"{path}: block must be a mapping")

    unexpected = set(block) - _EXECUTION_TRACE_BLOCK_KEYS
    if unexpected:
        names = sorted(repr(k) for k in unexpected)
        raise ValueError(f"{path}: unsupported keys: {names!r}")

    status = block.get("status")
    if not isinstance(status, str) or status not in {"disabled", "enabled"}:
        raise ValueError(f"{path}.status must be exactly disabled or enabled")

    mode = block.get("mode", "light")
    if not isinstance(mode, str) or mode not in EXECUTION_TRACE_MODES:
        raise ValueError(f"{path}.mode must be light or verbose (got {mode!r})")

    max_mb = block.get("max_mb", DEFAULT_EXECUTION_TRACE_MAX_MB)
    if (
        isinstance(max_mb, bool)
        or not isinstance(max_mb, int)
        or not MIN_EXECUTION_TRACE_MAX_MB <= max_mb <= MAX_EXECUTION_TRACE_MAX_MB
    ):
        raise ValueError(
            f"{path}.max_mb must be an integer from {MIN_EXECUTION_TRACE_MAX_MB} through {MAX_EXECUTION_TRACE_MAX_MB}"
        )

    trace_dir: str | None = None
    if "dir" in block:
        if block["dir"] is None:
            raise ValueError(f"{path}.dir must be a valid absolute path when specified")
        trace_dir = validate_execution_trace_dir(
            block["dir"], http_root=http_root, field=f"{path}.dir",
        )

    return {
        "status": status,
        "presence": "explicit",
        "mode": mode,
        "dir": trace_dir,
        "max_mb": max_mb,
    }


def _extract_ufm_section(global_or_ufm_doc: object, *, label: str) -> Mapping[str, object] | None:
    if not isinstance(global_or_ufm_doc, Mapping):
        raise ValueError(f"{label}: document must be a mapping")
    top_ufm = global_or_ufm_doc.get("ufm")
    if top_ufm is not None and not isinstance(top_ufm, Mapping):
        raise ValueError(f"{label}: ufm must be a mapping")

    srv_ufm: Mapping[str, object] | None = None
    if "servers" in global_or_ufm_doc:
        servers = global_or_ufm_doc.get("servers")
        if servers is not None:
            if not isinstance(servers, (list, tuple)):
                raise ValueError(f"{label}: servers must be a list")
            for item in servers:
                if isinstance(item, Mapping) and "ufm" in item:
                    candidate = item["ufm"]
                    if not isinstance(candidate, Mapping):
                        raise ValueError(f"{label}: servers[].ufm must be a mapping")
                    srv_ufm = candidate
                    break

    if top_ufm is not None and srv_ufm is not None:
        merged = dict(srv_ufm)
        for k, v in top_ufm.items():
            if k in merged and merged[k] != v and k in {"rest", "telemetry"}:
                raise ValueError(f"{label}: conflicting {k!r} in top-level ufm and servers[].ufm")
            merged[k] = v
        return merged
    if top_ufm is not None:
        return top_ufm
    if srv_ufm is not None:
        return srv_ufm
    if any(k in global_or_ufm_doc for k in ("rest", "telemetry", "vip", "interfaces")):
        return global_or_ufm_doc  # passed ufm mapping directly
    return None


def _validate_ufm_http_url(value: object, *, field: str) -> str:
    if not isinstance(value, str) or not value or value != value.strip():
        raise ValueError(f"{field} must be a non-empty URL string")
    if re.search(r"[\s\x00-\x1f\x7f<>\"']", value):
        raise ValueError(f"{field} contains unsafe characters")
    parsed = urllib.parse.urlsplit(value)
    if parsed.scheme.casefold() not in {"http", "https"}:
        raise ValueError(f"{field} scheme must be http or https")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError(f"{field} must not embed credentials in URL")
    if not parsed.hostname:
        raise ValueError(f"{field} must contain a valid hostname or IP")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"{field} has invalid port") from exc
    if port is not None and not 1 <= port <= 65535:
        raise ValueError(f"{field} port must be between 1 and 65535")
    return value


def normalize_ufm_rest_policy(global_or_ufm_doc: object) -> dict[str, object]:
    """Validate and normalize optional `ufm.rest` observation policy (`v3.1.23 OBS-1`)."""
    path = "ufm.rest"
    ufm_sec = _extract_ufm_section(global_or_ufm_doc, label=path)
    if ufm_sec is None or "rest" not in ufm_sec:
        return {
            "status": "enabled",
            "presence": "absent",
            "mode": "local",
            "url": None,
            "port": DEFAULT_UFM_REST_PORT,
            "auth_mode": "remote_user",
            "remote_user": "admin",
            "username": None,
            "token_file": None,
            "credentials_file": None,
            "verify_tls": False,
            "timeout_sec": DEFAULT_UFM_REST_TIMEOUT_SEC,
            "max_response_bytes": DEFAULT_UFM_REST_MAX_RESPONSE_BYTES,
        }

    block = ufm_sec["rest"]
    if not isinstance(block, Mapping):
        raise ValueError(f"{path}: block must be a mapping")
    allowed = {
        "status", "mode", "url", "endpoint", "port", "auth_mode",
        "remote_user", "username", "token_file", "credentials_file",
        "verify_tls", "timeout", "timeout_sec", "max_response_bytes",
    }
    unexpected = set(block) - allowed
    if unexpected:
        raise ValueError(f"{path}: unsupported keys: {sorted(repr(k) for k in unexpected)!r}")

    status = block.get("status", "enabled")
    if not isinstance(status, str) or status not in {"disabled", "enabled"}:
        raise ValueError(f"{path}.status must be disabled or enabled")

    raw_url = block.get("url") if "url" in block else block.get("endpoint")
    url = _validate_ufm_http_url(raw_url, field=f"{path}.url") if raw_url is not None else None

    port = block.get("port", 443 if (url and url.lower().startswith("https://")) else DEFAULT_UFM_REST_PORT)
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError(f"{path}.port must be an integer from 1 through 65535")

    mode = block.get("mode", "remote" if url is not None else "local")
    if not isinstance(mode, str) or mode not in {"local", "remote"}:
        raise ValueError(f"{path}.mode must be local or remote")

    token_file = block.get("token_file")
    if token_file is not None and (
        not isinstance(token_file, str) or not _UFM_SAFE_TOKEN_FILE_RE.fullmatch(token_file)
    ):
        raise ValueError(f"{path}.token_file must be a safe basename inside the project directory")

    credentials_file = block.get("credentials_file")
    if credentials_file is not None and (
        not isinstance(credentials_file, str) or not _UFM_SAFE_TOKEN_FILE_RE.fullmatch(credentials_file)
    ):
        raise ValueError(f"{path}.credentials_file must be a safe basename inside the project directory")

    remote_user = block.get("remote_user", "admin")
    if not isinstance(remote_user, str) or not _UFM_SAFE_USER_RE.fullmatch(remote_user):
        raise ValueError(f"{path}.remote_user must be a valid username")

    username = block.get("username")
    if username is not None and (
        not isinstance(username, str) or not _UFM_SAFE_USER_RE.fullmatch(username)
    ):
        raise ValueError(f"{path}.username must be a valid username")

    default_auth = "token" if token_file else ("basic" if (credentials_file or username) else "remote_user")
    auth_mode = block.get("auth_mode", default_auth)
    if not isinstance(auth_mode, str) or auth_mode not in {"remote_user", "token", "basic"}:
        raise ValueError(f"{path}.auth_mode must be remote_user, token, or basic")

    verify_tls = block.get("verify_tls", False)
    if isinstance(verify_tls, bool):
        norm_verify: bool | str = verify_tls
    elif isinstance(verify_tls, str) and _BCM_CERT_FILE_RE.fullmatch(verify_tls):
        norm_verify = verify_tls
    else:
        raise ValueError(f"{path}.verify_tls must be a boolean or .pem/.crt/.cer file name")

    timeout_sec = block.get("timeout_sec", block.get("timeout", DEFAULT_UFM_REST_TIMEOUT_SEC))
    if isinstance(timeout_sec, bool) or not isinstance(timeout_sec, int) or not 1 <= timeout_sec <= 120:
        raise ValueError(f"{path}.timeout_sec must be an integer from 1 through 120")

    max_bytes = block.get("max_response_bytes", DEFAULT_UFM_REST_MAX_RESPONSE_BYTES)
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or not 1024 <= max_bytes <= 64 * 1024 * 1024:
        raise ValueError(f"{path}.max_response_bytes must be an integer from 1024 through 67108864")

    return {
        "status": status,
        "presence": "explicit",
        "mode": mode,
        "url": url,
        "port": port,
        "auth_mode": auth_mode,
        "remote_user": remote_user,
        "username": username,
        "token_file": token_file,
        "credentials_file": credentials_file,
        "verify_tls": norm_verify,
        "timeout_sec": timeout_sec,
        "max_response_bytes": max_bytes,
    }


def normalize_ufm_telemetry_policy(global_or_ufm_doc: object) -> dict[str, object]:
    """Validate and normalize optional `ufm.telemetry` CSV observation policy (`v3.1.23 OBS-1`)."""
    path = "ufm.telemetry"
    ufm_sec = _extract_ufm_section(global_or_ufm_doc, label=path)
    if ufm_sec is None or "telemetry" not in ufm_sec:
        return {
            "status": "enabled",
            "presence": "absent",
            "host": "127.0.0.1",
            "primary_port": DEFAULT_UFM_TELEMETRY_PRIMARY_PORT,
            "secondary_port": DEFAULT_UFM_TELEMETRY_SECONDARY_PORT,
            "primary_path": DEFAULT_UFM_TELEMETRY_PATH,
            "secondary_path": DEFAULT_UFM_TELEMETRY_PATH,
            "primary_url": f"http://127.0.0.1:{DEFAULT_UFM_TELEMETRY_PRIMARY_PORT}{DEFAULT_UFM_TELEMETRY_PATH}",
            "secondary_url": f"http://127.0.0.1:{DEFAULT_UFM_TELEMETRY_SECONDARY_PORT}{DEFAULT_UFM_TELEMETRY_PATH}",
            "timeout_sec": DEFAULT_UFM_TELEMETRY_TIMEOUT_SEC,
            "max_response_bytes": DEFAULT_UFM_TELEMETRY_MAX_RESPONSE_BYTES,
        }

    block = ufm_sec["telemetry"]
    if not isinstance(block, Mapping):
        raise ValueError(f"{path}: block must be a mapping")
    allowed = {
        "status", "host", "primary_port", "secondary_port",
        "primary_path", "secondary_path", "xcset_path",
        "primary_url", "secondary_url",
        "timeout", "timeout_sec", "max_response_bytes",
    }
    unexpected = set(block) - allowed
    if unexpected:
        raise ValueError(f"{path}: unsupported keys: {sorted(repr(k) for k in unexpected)!r}")

    status = block.get("status", "enabled")
    if not isinstance(status, str) or status not in {"disabled", "enabled"}:
        raise ValueError(f"{path}.status must be disabled or enabled")

    host = block.get("host", "127.0.0.1")
    if not isinstance(host, str) or not host.strip() or re.search(r"[\s/@\x00-\x1f\x7f]", host):
        raise ValueError(f"{path}.host must be a valid host or IP")
    host = host.strip()

    primary_port = block.get("primary_port", DEFAULT_UFM_TELEMETRY_PRIMARY_PORT)
    secondary_port = block.get("secondary_port", DEFAULT_UFM_TELEMETRY_SECONDARY_PORT)
    for p_label, p_val in (("primary_port", primary_port), ("secondary_port", secondary_port)):
        if isinstance(p_val, bool) or not isinstance(p_val, int) or not 1 <= p_val <= 65535:
            raise ValueError(f"{path}.{p_label} must be an integer from 1 through 65535")
    if primary_port == secondary_port and "primary_url" not in block and "secondary_url" not in block:
        raise ValueError(f"{path}.primary_port and secondary_port must be distinct")

    base_xcset = block.get("xcset_path", DEFAULT_UFM_TELEMETRY_PATH)
    primary_path = block.get("primary_path", base_xcset)
    secondary_path = block.get("secondary_path", base_xcset)
    for path_label, path_val in (("primary_path", primary_path), ("secondary_path", secondary_path)):
        if (
            not isinstance(path_val, str)
            or not path_val.startswith("/")
            or re.search(r"[\s\x00-\x1f\x7f]", path_val)
            or ".." in path_val.split("/")
        ):
            raise ValueError(f"{path}.{path_label} must be a safe absolute URL path")

    primary_url = (
        _validate_ufm_http_url(block["primary_url"], field=f"{path}.primary_url")
        if "primary_url" in block and block["primary_url"] is not None
        else f"http://{host}:{primary_port}{primary_path}"
    )
    secondary_url = (
        _validate_ufm_http_url(block["secondary_url"], field=f"{path}.secondary_url")
        if "secondary_url" in block and block["secondary_url"] is not None
        else f"http://{host}:{secondary_port}{secondary_path}"
    )

    timeout_sec = block.get("timeout_sec", block.get("timeout", DEFAULT_UFM_TELEMETRY_TIMEOUT_SEC))
    if isinstance(timeout_sec, bool) or not isinstance(timeout_sec, int) or not 1 <= timeout_sec <= 120:
        raise ValueError(f"{path}.timeout_sec must be an integer from 1 through 120")

    max_bytes = block.get("max_response_bytes", DEFAULT_UFM_TELEMETRY_MAX_RESPONSE_BYTES)
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or not 1024 <= max_bytes <= 128 * 1024 * 1024:
        raise ValueError(f"{path}.max_response_bytes must be an integer from 1024 through 134217728")

    return {
        "status": status,
        "presence": "explicit",
        "host": host,
        "primary_port": primary_port,
        "secondary_port": secondary_port,
        "primary_path": primary_path,
        "secondary_path": secondary_path,
        "primary_url": primary_url,
        "secondary_url": secondary_url,
        "timeout_sec": timeout_sec,
        "max_response_bytes": max_bytes,
    }


def normalize_ufm_obs_policy(global_or_ufm_doc: object) -> dict[str, dict[str, object]]:
    """Return combined normalized `{"rest": ..., "telemetry": ...}` policy (`v3.1.23 OBS-1`)."""
    return {
        "rest": normalize_ufm_rest_policy(global_or_ufm_doc),
        "telemetry": normalize_ufm_telemetry_policy(global_or_ufm_doc),
    }


def _canonicalize_yaml_domain_value(value: object) -> object:
    if isinstance(value, Mapping):
        out: dict[str, object] = {}
        for k, v in value.items():
            key_str = k if isinstance(k, str) else f"__key_{type(k).__name__}:{k!r}"
            out[key_str] = _canonicalize_yaml_domain_value(v)
        return out
    if isinstance(value, (list, tuple)):
        return [_canonicalize_yaml_domain_value(item) for item in value]
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    return {"__yaml_scalar__": type(value).__name__, "value": str(value)}


DEFAULT_BER_THRESHOLD: float = 1.5e-12


def normalize_ber_threshold(global_or_switch_doc: object) -> float:
    """Validate and normalize `common.switch.ber-threshold` (default `1.5e-12`, strictly in `(0, 1)`)."""
    raw: object = None
    if isinstance(global_or_switch_doc, Mapping):
        if "ber-threshold" in global_or_switch_doc:
            raw = global_or_switch_doc.get("ber-threshold")
        else:
            common = global_or_switch_doc.get("common")
            if isinstance(common, Mapping):
                sw = common.get("switch")
                if isinstance(sw, Mapping) and "ber-threshold" in sw:
                    raw = sw.get("ber-threshold")
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return DEFAULT_BER_THRESHOLD
    if isinstance(raw, bool):
        raise ValueError(f"common.switch.ber-threshold must be a positive float < 1, got {raw!r}")
    try:
        val = float(str(raw).strip() if isinstance(raw, str) else raw)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"common.switch.ber-threshold is not a valid number: {raw!r}") from exc
    import math
    if not math.isfinite(val) or val <= 0.0 or val >= 1.0:
        raise ValueError(f"common.switch.ber-threshold must satisfy 0 < threshold < 1, got {raw!r}")
    return val


def is_pure_monitor_mode_doc(doc: Mapping[str, object]) -> bool:
    """Return True when both `common.mgmt.ztp` and `common.mgmt.dhcp-server` are explicitly `disabled`."""
    if not isinstance(doc, Mapping):
        return False
    common = doc.get("common")
    if not isinstance(common, Mapping):
        return False
    mgmt = common.get("mgmt")
    if not isinstance(mgmt, Mapping):
        return False
    ztp = mgmt.get("ztp")
    dhcp_srv = mgmt.get("dhcp-server")
    ztp_status = str(ztp.get("status") if isinstance(ztp, Mapping) else "").strip().casefold()
    dhcp_status = str(dhcp_srv.get("status") if isinstance(dhcp_srv, Mapping) else "").strip().casefold()
    return ztp_status == "disabled" and dhcp_status == "disabled"


_is_pure_monitor_non_ztp_mode = is_pure_monitor_mode_doc


def compute_global_yaml_domain_hashes(global_doc: Mapping[str, object]) -> dict[str, str]:
    """Partition `01-global.yaml` into `ztp_delivery_sha256` and `independent_ops_sha256` (`v3.1.25 R25-25`).

    `independent_ops_sha256` covers:
      - `switches[].{ib,nvl}.upgrade` (and mapping-form `switches.{ib,nvl}.upgrade`),
      - `switches[].{eth,spx,ib,nvl}.version` ONLY when both `ztp` and `dhcp-server` are `disabled`
        (pure HTTP/Monitor mode where `version` is used solely for Monitor UI target comparison),
      - entire top-level `ufm` mapping and `servers[].ufm` / mapping-form `servers.ufm` blocks
        (while retaining any non-`ufm` server keys such as `mgmt_relay` in `ztp_delivery_v1`),
      - `common.mgmt.{issue-tracker,bcm,execution-trace}`,
      - `common.switch.ber-threshold`.
    """
    if not isinstance(global_doc, Mapping):
        raise ValueError("global_doc must be a mapping")

    pure_monitor_mode = is_pure_monitor_mode_doc(global_doc)
    ztp_doc = _canonicalize_yaml_domain_value(global_doc)
    assert isinstance(ztp_doc, dict)
    indep_doc: dict[str, object] = {}

    # 1) common.mgmt.{issue-tracker, bcm, execution-trace} & common.switch.ber-threshold
    common = ztp_doc.get("common")
    if isinstance(common, dict):
        mgmt = common.get("mgmt")
        if isinstance(mgmt, dict):
            stripped_mgmt = False
            mgmt_ops: dict[str, object] = {}
            for mgmt_key in ("issue-tracker", "bcm", "minerva", "execution-trace"):
                if mgmt_key in mgmt:
                    mgmt_ops[mgmt_key] = mgmt.pop(mgmt_key)
                    stripped_mgmt = True
            if mgmt_ops:
                indep_doc["common.mgmt"] = mgmt_ops
            if stripped_mgmt and not mgmt:
                common.pop("mgmt", None)
        sw_common = common.get("switch")
        if isinstance(sw_common, dict) and "ber-threshold" in sw_common:
            indep_doc["common.switch.ber-threshold"] = sw_common.pop("ber-threshold")
            if not sw_common:
                common.pop("switch", None)
        if not common:
            ztp_doc.pop("common", None)

    # 2) switches[].{ib,nvl}.upgrade + pure-monitor-mode switches[].{eth,spx,ib,nvl}.version
    switches = ztp_doc.get("switches")
    if isinstance(switches, list):
        sw_ops: list[dict[str, object]] = []
        sw_ver_ops: list[dict[str, object]] = []
        for idx, entry in enumerate(switches):
            if not isinstance(entry, dict):
                continue
            for fam in ("ib", "nvl"):
                fam_cfg = entry.get(fam)
                if isinstance(fam_cfg, dict) and "upgrade" in fam_cfg:
                    sw_ops.append({
                        "index": idx,
                        "family": fam,
                        "upgrade": fam_cfg.pop("upgrade"),
                    })
            if pure_monitor_mode:
                for fam in ("eth", "spx", "ib", "nvl"):
                    fam_cfg = entry.get(fam)
                    if isinstance(fam_cfg, dict) and "version" in fam_cfg:
                        sw_ver_ops.append({
                            "index": idx,
                            "family": fam,
                            "version": fam_cfg.pop("version"),
                        })
        if sw_ops:
            indep_doc["switches.upgrade"] = sw_ops
        if sw_ver_ops:
            indep_doc["switches.monitor_version"] = sw_ver_ops
    elif isinstance(switches, dict):
        sw_map_ops: dict[str, object] = {}
        sw_map_ver: dict[str, object] = {}
        for fam in ("ib", "nvl"):
            fam_cfg = switches.get(fam)
            if isinstance(fam_cfg, dict) and "upgrade" in fam_cfg:
                sw_map_ops[fam] = fam_cfg.pop("upgrade")
        if pure_monitor_mode:
            for fam in ("eth", "spx", "ib", "nvl"):
                fam_cfg = switches.get(fam)
                if isinstance(fam_cfg, dict) and "version" in fam_cfg:
                    sw_map_ver[fam] = fam_cfg.pop("version")
        if sw_map_ops:
            indep_doc["switches.upgrade"] = sw_map_ops
        if sw_map_ver:
            indep_doc["switches.monitor_version"] = sw_map_ver

    # 3) R25-25: entire top-level `ufm` and `servers[].ufm` / mapping-form `servers.ufm`
    if "ufm" in ztp_doc and (isinstance(ztp_doc["ufm"], dict) or ztp_doc["ufm"] is None):
        indep_doc["ufm"] = ztp_doc.pop("ufm")

    servers = ztp_doc.get("servers")
    if isinstance(servers, list):
        srv_ufm_blocks: list[dict[str, object]] = []
        empty_indices: list[int] = []
        for idx, srv_entry in enumerate(servers):
            if isinstance(srv_entry, dict) and "ufm" in srv_entry:
                srv_ufm_blocks.append({
                    "index": idx,
                    "ufm": srv_entry.pop("ufm"),
                })
                if not srv_entry:
                    empty_indices.append(idx)
        for idx in reversed(empty_indices):
            servers.pop(idx)
        if empty_indices and not servers:
            ztp_doc.pop("servers", None)
        if srv_ufm_blocks:
            indep_doc["servers.ufm"] = srv_ufm_blocks
    elif isinstance(servers, dict) and "ufm" in servers:
        indep_doc["servers.ufm_map"] = servers.pop("ufm")
        if not servers:
            ztp_doc.pop("servers", None)

    ztp_bytes = canonical_collection_cycle_json({
        "domain": "ztp_delivery_v1",
        "payload": ztp_doc,
    })
    indep_bytes = canonical_collection_cycle_json({
        "domain": "independent_ops_v1",
        "payload": indep_doc,
    })
    return {
        "ztp_delivery_sha256": hashlib.sha256(ztp_bytes).hexdigest(),
        "independent_ops_sha256": hashlib.sha256(indep_bytes).hexdigest(),
    }


def normalize_host_port_label(
    port_label: str,
    port_mappings: Mapping[str, str] | None = None,
) -> str:
    """Normalize a P2P or host-OS interface name using project rules + REQ26 defaults (`BMC->rf0`, `ipmi->rf0`, `mgmt->eth0`)."""
    cleaned = str(port_label or "").strip()
    if not cleaned:
        return ""
    folded = cleaned.casefold()
    if port_mappings:
        if cleaned in port_mappings:
            return port_mappings[cleaned]
        for src, dst in port_mappings.items():
            if str(src).strip().casefold() == folded:
                return dst
    if folded in DEFAULT_HOST_PORT_MAPPINGS:
        return DEFAULT_HOST_PORT_MAPPINGS[folded]
    return cleaned


def _optional_input_state_and_sha256(
    path: Path | str | None,
    explicit_sha256: str | None,
    *,
    field: str,
    max_bytes: int = 256 * 1024 * 1024,
) -> tuple[str, str]:
    if explicit_sha256 is not None:
        norm = str(explicit_sha256).strip().lower()
        if norm in {"", "missing"}:
            return ("missing", "missing")
        _require_collection_cycle_sha256(norm, field)
        return ("present", norm)
    if path is None:
        return ("missing", "missing")

    file_path = Path(path)
    try:
        outer = file_path.lstat()
    except FileNotFoundError:
        return ("missing", "missing")

    if stat.S_ISLNK(outer.st_mode):
        link_target = os.readlink(file_path)
        open_target = Path(link_target) if os.path.isabs(link_target) else (file_path.parent / link_target)
        try:
            target_stat = open_target.lstat()
        except FileNotFoundError:
            return ("missing", "missing")
        if stat.S_ISLNK(target_stat.st_mode):
            raise ValueError(f"{field}: multi-hop symlink chain rejected: {file_path}")
        if not stat.S_ISREG(target_stat.st_mode):
            raise ValueError(f"{field}: symlink target is not a regular file: {file_path}")
    elif stat.S_ISREG(outer.st_mode):
        open_target = file_path
    else:
        raise ValueError(f"{field}: path is not a regular file: {file_path}")

    flags = os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(open_target, flags)
    except FileNotFoundError:
        return ("missing", "missing")
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{field}: opened descriptor is not regular: {open_target}")
        if st.st_size > max_bytes:
            raise ValueError(f"{field}: file exceeds max_bytes ({st.st_size} > {max_bytes})")
        hasher = hashlib.sha256()
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"{field}: file grew past max_bytes while hashing")
            hasher.update(chunk)
        return ("present", hasher.hexdigest())
    finally:
        os.close(fd)


def validation_switch_networks(project_dir: Path | None) -> dict[str, str]:
    """Return only the authoritative inventory membership used for cable ownership."""
    if project_dir is None:
        return {}
    path = Path(project_dir) / "02-devices_config.csv"
    if not path.is_file():
        return {}
    families = {"eth": "eth", "eth_spx": "eth", "spx": "spx",
                "spx_leaf": "spx", "spx_spine": "spx"}
    result = {}
    with path.open(encoding="utf-8-sig", newline="") as stream:
        for row in csv.DictReader(stream):
            name = (row.get("hostname") or "").strip().casefold()
            kind = (row.get("type") or "").strip().casefold()
            if name and not name.startswith("#") and kind in families:
                result[name] = families[kind]
    return result


def compute_eth_validation_provenance(
    *,
    network: str = "eth",
    switch_networks: Mapping[str, str] | None = None,
    archive: Path | str | None = None,
    archive_sha256: str | None = None,
    dot: Path | str | None = None,
    dot_sha256: str | None = None,
    p2p: Path | str | None = None,
    p2p_sha256: str | None = None,
    project_dir: Path | str | None = None,
    p2p_rules_dir: Path | str | None = None,
    inventory_rule: Path | str | None = None,
    inventory_sha256: str | None = None,
    port_mapping_rule: Path | str | None = None,
    port_mapping_sha256: str | None = None,
    splitter_rule: Path | str | None = None,
    splitter_sha256: str | None = None,
    aliases: Path | str | None = None,
    aliases_sha256: str | None = None,
    host_interfaces: Path | str | None = None,
    host_interfaces_sha256: str | None = None,
    location: Path | str | None = None,
    location_sha256: str | None = None,
) -> dict[str, object]:
    """Compute the shared 5-input versioned ETH Link Validation provenance digest (`REQ26`)."""
    proj_path = Path(project_dir) if project_dir is not None else None
    rules_dir = (
        Path(p2p_rules_dir)
        if p2p_rules_dir is not None
        else ((proj_path / "p2p-rules") if proj_path is not None else None)
    )

    eff_p2p = p2p if p2p is not None else ((proj_path / "p2p.xlsx") if proj_path is not None else None)
    eff_inv = inventory_rule if inventory_rule is not None else (
        (rules_dir / "01-inventory.log") if rules_dir is not None else None
    )
    eff_pm = port_mapping_rule if port_mapping_rule is not None else (
        (rules_dir / "02-port-mapping.log") if rules_dir is not None else None
    )
    eff_sp = splitter_rule if splitter_rule is not None else (
        (rules_dir / "03-splitter.log") if rules_dir is not None else None
    )
    eff_aliases = aliases if aliases is not None else (
        (proj_path / "04-device-aliases.csv") if proj_path is not None else None
    )
    eff_host_ifaces = host_interfaces if host_interfaces is not None else (
        (proj_path / HOST_INTERFACES_FILENAME) if proj_path is not None else None
    )

    arch_state, arch_sha = _optional_input_state_and_sha256(archive, archive_sha256, field="archive")
    dot_state, dot_sha = _optional_input_state_and_sha256(dot, dot_sha256, field="dot")
    p2p_state, p2p_sha = _optional_input_state_and_sha256(eff_p2p, p2p_sha256, field="p2p")
    inv_state, inv_sha = _optional_input_state_and_sha256(eff_inv, inventory_sha256, field="inventory_rule")
    pm_state, pm_sha = _optional_input_state_and_sha256(eff_pm, port_mapping_sha256, field="port_mapping_rule")
    sp_state, sp_sha = _optional_input_state_and_sha256(eff_sp, splitter_sha256, field="splitter_rule")
    al_state, al_sha = _optional_input_state_and_sha256(eff_aliases, aliases_sha256, field="device_aliases")
    hi_state, hi_sha = _optional_input_state_and_sha256(
        eff_host_ifaces, host_interfaces_sha256, field="host_interfaces",
    )
    loc_state, loc_sha = _optional_input_state_and_sha256(location, location_sha256, field="location")

    if network not in {"eth", "spx"}:
        raise ValueError("expected network eth or spx")
    if switch_networks is None:
        switch_networks = validation_switch_networks(proj_path)
    rules_payload = {
        "network": network,
        "switch_networks": dict(sorted(switch_networks.items())),
        "validation_rules_version": "v3.1.28-six-categories",
        "inventory": {"state": inv_state, "sha256": inv_sha},
        "port_mapping": {"state": pm_state, "sha256": pm_sha},
        "splitter": {"state": sp_state, "sha256": sp_sha},
    }
    rules_combined_sha = hashlib.sha256(canonical_collection_cycle_json(rules_payload)).hexdigest()

    inputs_obj = {
        "archive": {"state": arch_state, "sha256": arch_sha},
        "topology": {
            "dot": {"state": dot_state, "sha256": dot_sha},
            "p2p": {"state": p2p_state, "sha256": p2p_sha},
        },
        "p2p_rules": {
            **rules_payload,
            "combined_sha256": rules_combined_sha,
        },
        "device_aliases": {"state": al_state, "sha256": al_sha},
        "host_interfaces": {"state": hi_state, "sha256": hi_sha},
        "location": {"state": loc_state, "sha256": loc_sha},
    }
    provenance_sha256 = hashlib.sha256(
        canonical_collection_cycle_json({
            "schema": ETH_VALIDATION_PROVENANCE_SCHEMA,
            "inputs": inputs_obj,
        })
    ).hexdigest()

    report_properties = {
        "lldp_prov_schema": ETH_VALIDATION_PROVENANCE_SCHEMA,
        "lldp_prov_network": network,
        "lldp_prov_archive_sha256": arch_sha,
        "lldp_prov_dot_sha256": dot_sha,
        "lldp_prov_p2p_sha256": p2p_sha,
        "lldp_prov_inventory_sha256": inv_sha,
        "lldp_prov_port_mapping_sha256": pm_sha,
        "lldp_prov_splitter_sha256": sp_sha,
        "lldp_prov_rules_sha256": rules_combined_sha,
        "lldp_prov_aliases_sha256": al_sha,
        "lldp_prov_host_interfaces_sha256": hi_sha,
        "lldp_prov_location_sha256": loc_sha,
        "lldp_prov_digest": provenance_sha256,
    }
    return {
        "schema": ETH_VALIDATION_PROVENANCE_SCHEMA,
        "inputs": inputs_obj,
        "report_properties": report_properties,
        "provenance_sha256": provenance_sha256,
    }


def normalize_issue_tracker_policy(
        global_document: object,
        *,
        include_optional: bool = False) -> dict[str, object]:
    """Validate and normalize ``common.mgmt.issue-tracker`` without mutation.

    This setup/load handoff does not discharge the nonvacuous L2b integration
    gate: the eventual real publisher must re-read and normalize on every
    publish attempt. No placeholder publisher belongs in this module.
    """
    path = _ISSUE_TRACKER_PATH
    if not isinstance(global_document, dict):
        raise ValueError(f"{path}: global document must be a mapping")
    try:
        schema_version = detect_global_schema_version(global_document)
    except ValueError as exc:
        raise ValueError(f"{path}: {exc}") from exc

    if "common" not in global_document:
        block_present = False
        block = None
    else:
        common = global_document["common"]
        if not isinstance(common, dict):
            raise ValueError(f"{path}: common must be a mapping")
        if "mgmt" not in common:
            block_present = False
            block = None
        else:
            mgmt = common["mgmt"]
            if not isinstance(mgmt, dict):
                raise ValueError(f"{path}: common.mgmt must be a mapping")
            block_present = "issue-tracker" in mgmt
            block = mgmt.get("issue-tracker")

    if not block_present:
        base_absent: dict[str, object] = {
            "status": "disabled",
            "presence": "absent",
            "spreadsheet_id": None,
            "publish_every_cycles": 1,
        }
        if include_optional:
            base_absent["google_proxy"] = None
            base_absent["instance"] = None
        return base_absent
    if schema_version != CURRENT_GLOBAL_SCHEMA_VERSION:
        raise ValueError(f"{path}: schema v1 documents forbid this block")
    if not isinstance(block, dict):
        raise ValueError(f"{path}: block must be a mapping")

    allowed = {
        "status", "spreadsheet_id", "credentials",
        "publish_every_cycles", "google_proxy", "instance",
    }
    unexpected = set(block) - allowed
    if unexpected:
        names = sorted(repr(key) for key in unexpected)
        raise ValueError(f"{path}: unsupported keys: {names!r}")

    status = block.get("status")
    if not isinstance(status, str) or status not in {"disabled", "enabled"}:
        raise ValueError(f"{path}.status must be exactly disabled or enabled")
    cycles = block.get("publish_every_cycles", 1)
    if isinstance(cycles, bool) or not isinstance(cycles, int) or cycles < 1:
        raise ValueError(
            f"{path}.publish_every_cycles must be an integer >= 1, excluding bool"
        )

    google_proxy: str | None = None
    if "google_proxy" in block:
        google_proxy = validate_google_proxy_url(
            block["google_proxy"], field=f"{path}.google_proxy",
        )

    instance: str | None = None
    if "instance" in block:
        raw_inst = block["instance"]
        if not isinstance(raw_inst, str):
            raise ValueError(f"{path}.instance must be a string")
        if raw_inst != raw_inst.strip() or (
            raw_inst != "" and _ISSUE_TRACKER_INSTANCE_RE.fullmatch(raw_inst) is None
        ):
            raise ValueError(
                f"{path}.instance must be empty or match [A-Za-z0-9][A-Za-z0-9_.-]{{0,63}}"
            )
        instance = raw_inst

    if status == "disabled":
        if "spreadsheet_id" in block:
            raise ValueError(f"{path}.spreadsheet_id is forbidden when disabled")
        if "credentials" in block:
            raise ValueError(f"{path}.credentials is forbidden when disabled")
        spreadsheet_id = None
    else:
        credentials = block.get("credentials", DEFAULT_ISSUE_TRACKER_CREDENTIALS)
        if (
            not isinstance(credentials, str)
            or _ISSUE_TRACKER_CREDENTIALS.fullmatch(credentials) is None
        ):
            raise ValueError(
                f"{path}.credentials must be a .json file name in the project directory"
            )
        spreadsheet_id = extract_spreadsheet_id(
            block.get("spreadsheet_id"), field=f"{path}.spreadsheet_id",
        )

    normalized: dict[str, object] = {
        "status": status,
        "presence": "explicit",
        "spreadsheet_id": spreadsheet_id,
        "publish_every_cycles": cycles,
    }
    if "google_proxy" in block or include_optional:
        normalized["google_proxy"] = google_proxy
    if "instance" in block or include_optional:
        normalized["instance"] = instance
    return normalized


def issue_tracker_credentials_name(global_document: object) -> str | None:
    """The service account file name of an enabled online Issue Tracker sync, else None.

    Validates the whole block first (same rules as normalize_issue_tracker_policy); the file itself is
    checked where the project directory is known (monitor/issue-tracker/issue-tracker-sync.py).
    """
    if normalize_issue_tracker_policy(global_document)["status"] != "enabled":
        return None
    block = global_document["common"]["mgmt"]["issue-tracker"]
    return block.get("credentials", DEFAULT_ISSUE_TRACKER_CREDENTIALS)


def issue_tracker_google_proxy(global_document: object) -> str | None:
    """Validated `google_proxy` URL for an enabled online Issue Tracker sync, else None."""
    policy = normalize_issue_tracker_policy(global_document, include_optional=True)
    if policy["status"] != "enabled":
        return None
    return policy.get("google_proxy")  # type: ignore[return-value]


def issue_tracker_instance(global_document: object) -> str | None:
    """Validated `instance` label for an enabled online Issue Tracker sync, else None."""
    policy = normalize_issue_tracker_policy(global_document, include_optional=True)
    if policy["status"] != "enabled":
        return None
    val = policy.get("instance")
    return str(val) if isinstance(val, str) and val else None


def normalize_v2_vrr_policy(eth_config: object) -> dict[str, object]:
    """Validate and normalize the schema-v2 project-wide VRR policy."""
    if not isinstance(eth_config, dict):
        raise ValueError("schema 2 要求 switches.eth 为 mapping")
    raw = eth_config.get("vrr")
    if not isinstance(raw, dict):
        raise ValueError("schema 2 要求 switches.eth.vrr 为 mapping")
    base_mac = str(raw.get("base_mac") or "").strip().lower()
    if not _MAC_ADDRESS.fullmatch(base_mac):
        raise ValueError("switches.eth.vrr.base_mac 必须是合法 48-bit MAC")
    base_value = int(base_mac.replace(":", ""), 16)
    first_octet = int(base_mac[:2], 16)
    if base_value == 0 or first_octet & 0x01:
        raise ValueError(
            "switches.eth.vrr.base_mac 必须是非零 unicast MAC"
        )
    if not first_octet & 0x02:
        raise ValueError(
            "switches.eth.vrr.base_mac 必须使用 locally administered MAC"
        )
    if base_value & 0xFFFF:
        raise ValueError(
            "switches.eth.vrr.base_mac 的低 16 bit 必须为 0，"
            "用于编码四位十进制 VLAN ID"
        )
    if base_value + 0x4094 > 0xFFFFFFFFFFFF:
        raise ValueError("switches.eth.vrr.base_mac 加 VLAN 编码后会溢出")
    gateway = raw.get("gateway_ip")
    if gateway is None:
        gateway_mode = "subnet_maximum"
    elif isinstance(gateway, str):
        gateway_mode = gateway.strip().casefold()
    else:
        gateway_mode = ""
    if gateway_mode not in {"subnet_maximum", "subnet_minimum"}:
        raise ValueError(
            "switches.eth.vrr.gateway_ip 只允许 subnet_maximum、"
            "subnet_minimum、null 或省略"
        )
    return {
        "base_mac": base_mac,
        "base_value": base_value,
        "gateway_ip": gateway_mode,
    }


def normalize_redundancy_mac(value: object, *, label: str = "bond_mac") -> str:
    """Return one canonical non-zero unicast redundancy MAC."""
    if __package__:
        from . import device_identity as _identity
    else:
        import device_identity as _identity
    try:
        mac = _identity.normalize_mac(str(value or ""))
    except ValueError as exc:
        raise ValueError(f"{label} 必须是合法 48-bit MAC") from exc
    if not mac:
        raise ValueError(f"{label} 必须是合法 48-bit MAC")
    numeric = int(mac.replace(":", ""), 16)
    if numeric == 0 or int(mac[:2], 16) & 0x01:
        raise ValueError(f"{label} 必须是非零 unicast MAC")
    return mac


def normalize_v2_mlag_policy(eth_config: object) -> dict[str, object]:
    """Validate schema-v2 MLAG globals and index explicit IP overrides.

    Schema v2 derives MLAG membership from the device CSV ``bond_mac``.  The
    global document therefore no longer owns positional ``pairs``.  It can
    only provide an optional, MAC-keyed override for the VXLAN active-active
    shared address when automatic loopback derivation is unsuitable.
    """
    if not isinstance(eth_config, dict):
        raise ValueError("schema 2 要求 switches.eth 为 mapping")
    raw = eth_config.get("mlag")
    if raw is None:
        return {"shared_addresses": {}}
    if not isinstance(raw, dict):
        raise ValueError("schema 2 要求 switches.eth.mlag 为 mapping")
    if "pairs" in raw:
        raise ValueError(
            "schema 2 已删除 switches.eth.mlag.pairs；"
            "请将例外地址迁移到 mlag.shared-addresses[].bond-mac/anycast-ip"
        )

    entries = raw.get("shared-addresses", [])
    if not isinstance(entries, list):
        raise ValueError(
            "switches.eth.mlag.shared-addresses 必须是 list"
        )
    by_mac: dict[str, str] = {}
    by_ip: dict[str, str] = {}
    expected_keys = {"bond-mac", "anycast-ip"}
    for index, entry in enumerate(entries, 1):
        label = f"switches.eth.mlag.shared-addresses[{index}]"
        if not isinstance(entry, dict):
            raise ValueError(f"{label} 必须是 mapping")
        keys = set(entry)
        if keys != expected_keys:
            missing = sorted(expected_keys - keys)
            extra = sorted(keys - expected_keys)
            details = []
            if missing:
                details.append("缺少 " + ", ".join(missing))
            if extra:
                details.append("未知字段 " + ", ".join(extra))
            raise ValueError(f"{label} 字段无效：" + "；".join(details))

        bond_mac = normalize_redundancy_mac(
            entry.get("bond-mac"), label=f"{label}.bond-mac",
        )

        raw_ip = entry.get("anycast-ip")
        if not isinstance(raw_ip, str) or not raw_ip.strip() or "/" in raw_ip:
            raise ValueError(f"{label}.anycast-ip 必须是无 CIDR 的 IPv4 地址")
        try:
            parsed_ip = ipaddress.ip_address(raw_ip.strip())
        except ValueError as exc:
            raise ValueError(f"{label}.anycast-ip 必须是无 CIDR 的 IPv4 地址") from exc
        if not isinstance(parsed_ip, ipaddress.IPv4Address):
            raise ValueError(f"{label}.anycast-ip 必须是无 CIDR 的 IPv4 地址")
        anycast_ip = str(parsed_ip)

        if bond_mac in by_mac:
            raise ValueError(
                f"{label}.bond-mac 重复：{bond_mac}"
            )
        if anycast_ip in by_ip:
            raise ValueError(
                f"{label}.anycast-ip 重复：{anycast_ip}"
            )
        by_mac[bond_mac] = anycast_ip
        by_ip[anycast_ip] = bond_mac
    return {"shared_addresses": by_mac}


def v2_vrr_ipv4_plan(network: object, gateway_mode: str) -> dict[str, object]:
    """Return the strict two-sided three-address plan for one Border /29.

    A maximum-side Border owns N+4/N+5 with VRR N+6 and routes to the
    low-side peer gateway N+3.  A minimum-side Border owns N+2/N+3 with VRR
    N+1 and routes to the high-side peer gateway N+4.  This is deliberately
    a Border transit convention, not a generic rule for other switches.
    """
    try:
        parsed = ipaddress.ip_network(str(network), strict=False)
    except ValueError as exc:
        raise ValueError(f"Border VRR 网段无效：{network!r}") from exc
    if parsed.version != 4 or parsed.prefixlen != 29:
        raise ValueError(
            f"Border 三地址分区只适用于 /29 IPv4 网段：{parsed}"
        )
    if gateway_mode not in {"subnet_maximum", "subnet_minimum"}:
        raise ValueError(f"未知 VRR gateway_ip 模式：{gateway_mode!r}")

    start = parsed.network_address
    if gateway_mode == "subnet_maximum":
        gateway = start + 6
        device_ips = (start + 4, start + 5)
        peer_gateway = start + 3
    else:
        gateway = start + 1
        device_ips = (start + 2, start + 3)
        peer_gateway = start + 4
    return {
        "network": str(parsed),
        "gateway_ip": str(gateway),
        "device_ips": tuple(str(item) for item in device_ips),
        "peer_gateway_ip": str(peer_gateway),
    }


def _repeated_group_starts(
    columns: tuple[str, ...], start: int, end: int,
    group: tuple[str, ...], label: str,
    *, allow_empty: bool,
) -> tuple[int, ...]:
    selected = columns[start:end]
    if not selected:
        if allow_empty:
            return ()
        raise ValueError(f"devices_config.csv 缺少 {label} 字段组")
    width = len(group)
    if len(selected) % width:
        raise ValueError(
            f"devices_config.csv 的 {label} 列数不是 {width} 的整数倍"
        )
    starts = tuple(range(start, end, width))
    for offset in starts:
        if columns[offset:offset + width] != group:
            raise ValueError(
                f"devices_config.csv 的 {label} 必须重复字段组："
                + ",".join(group)
            )
    return starts


def _repeated_physical_group_starts(
    body: tuple[str, ...],
    body_phys: tuple[int, ...],
    start: int,
    end: int,
    group: tuple[str, ...],
    label: str,
    *,
    allow_empty: bool,
) -> tuple[int, ...]:
    log_starts = _repeated_group_starts(
        body, start, end, group, label, allow_empty=allow_empty,
    )
    width = len(group)
    phys_starts: list[int] = []
    for log_off in log_starts:
        grp_phys = body_phys[log_off : log_off + width]
        if grp_phys != tuple(range(grp_phys[0], grp_phys[0] + width)):
            raise ValueError(
                f"devices_config.csv 的 {label} 字段组内部禁止插入扩展列"
            )
        phys_starts.append(grp_phys[0])
    return tuple(phys_starts)


def _fallback_strip_extensions_with_positions(
    columns: tuple[str, ...],
    metadata_start: int,
) -> tuple[tuple[str, ...], tuple[int, ...], int, dict[str, int]]:
    if not columns:
        raise ValueError("devices_config.csv 表头为空")
    for idx, col in enumerate(columns):
        if not col:
            raise ValueError(f"devices_config.csv 第 {idx + 1} 列表头名称不能为空")
    fallback_exts = ("config_method", "sn")
    for idx in range(metadata_start, len(columns)):
        if columns[idx] in fallback_exts:
            raise ValueError(
                f"devices_config.csv 扩展列 {columns[idx]!r} 必须位于 source metadata 之前"
            )
    if columns[0] != "hostname":
        raise ValueError("devices_config.csv 首列必须为 hostname")
    body_cols: list[str] = []
    body_phys: list[int] = []
    ext_indices: dict[str, int] = {}
    for idx in range(metadata_start):
        col = columns[idx]
        if col in fallback_exts:
            if col in ext_indices:
                raise ValueError(f"devices_config.csv 扩展列 {col} 列重复")
            ext_indices[col] = idx
        else:
            body_cols.append(col)
            body_phys.append(idx)
    extension_start = (body_phys[-1] + 1) if body_phys else 0
    return tuple(body_cols), tuple(body_phys), extension_start, ext_indices


def _fallback_validate_base_prefix_positions(
    body: tuple[str, ...],
    body_phys: tuple[int, ...],
    *,
    min_base_columns: int = 11,
) -> dict[str, int]:
    expected = DEVICE_BASE_COLUMNS[:min_base_columns]
    if len(body) < min_base_columns or body[:min_base_columns] != expected:
        raise ValueError(
            f"devices_config.csv 前 {min_base_columns} 个基础列顺序必须为："
            + ",".join(expected)
        )
    if min_base_columns >= 5 and body_phys[4] != body_phys[3] + 1:
        raise ValueError("devices_config.csv 中 eth0_ip 与紧随其后的 netmask 之间禁止插入扩展列")
    has_eth1_pair = len(body) >= 9 and body[:9] == DEVICE_BASE_COLUMNS[:9]
    if (min_base_columns >= 9 or has_eth1_pair) and body_phys[8] != body_phys[7] + 1:
        raise ValueError("devices_config.csv 中 eth1_ip 与紧随其后的 netmask 之间禁止插入扩展列")
    matched_len = min_base_columns
    for idx in range(min_base_columns, min(len(body), len(DEVICE_BASE_COLUMNS))):
        if body[idx] != DEVICE_BASE_COLUMNS[idx]:
            break
        matched_len = idx + 1
    return {
        DISAMBIGUATED_BASE_COLUMNS[i]: body_phys[i]
        for i in range(matched_len)
    }


def parse_device_base_header(
    header: object,
    *,
    min_base_columns: int = 11,
) -> dict[str, object]:
    """Validate base devices CSV prefix (`min_base_columns`) with extensions at any valid column."""
    if not isinstance(header, (list, tuple)):
        raise ValueError("devices_config.csv 表头必须是 sequence")
    try:
        if __package__:
            from . import devices_csv as _devices_csv_mod
        else:
            import devices_csv as _devices_csv_mod
        return _devices_csv_mod.parse_device_base_header(
            header, min_base_columns=min_base_columns,
        )
    except ImportError:
        columns = tuple(str(item or "").strip().casefold() for item in header)
        if not columns:
            raise ValueError("devices_config.csv 表头为空")
        metadata_start = len(columns)
        for index, name in enumerate(columns):
            if name in DEVICE_SOURCE_METADATA_COLUMNS:
                metadata_start = index
                break
        metadata = columns[metadata_start:]
        if metadata and metadata != DEVICE_SOURCE_METADATA_COLUMNS:
            raise ValueError(
                "devices_config.csv source metadata 必须完整且位于末尾："
                + ",".join(DEVICE_SOURCE_METADATA_COLUMNS)
            )
        body, body_phys, extension_start, ext_indices = _fallback_strip_extensions_with_positions(
            columns, metadata_start,
        )
        base_indices = _fallback_validate_base_prefix_positions(
            body, body_phys, min_base_columns=min_base_columns,
        )
        return {
            "columns": columns,
            "metadata_start": metadata_start,
            "has_source_metadata": metadata_start < len(columns),
            "extension_start": extension_start,
            "extension_indices": ext_indices,
            "base_indices": base_indices,
            "body": body,
            "body_phys": body_phys,
        }


def parse_device_csv_layout(
    header: object, schema_version: int,
) -> DeviceCsvLayout:
    """Validate a complete v1/v2 devices CSV header and return its physical offsets.

    Schema v2 intentionally has no compatibility guessing: a project declaring
    v2 must use the v2 repeated VLAN/EVPN blocks and must not retain v1-only
    ``vrf_default``/``vrr_ip``/``vrr_mac`` input columns.
    """
    if schema_version not in SUPPORTED_GLOBAL_SCHEMA_VERSIONS:
        raise ValueError(f"不支持的 devices_config schema {schema_version}")
    if not isinstance(header, (list, tuple)):
        raise ValueError("devices_config.csv 表头必须是 sequence")
    columns = tuple(str(item or "").strip().casefold() for item in header)
    if not columns:
        raise ValueError("devices_config.csv 表头为空")

    metadata_start = len(columns)
    for index, name in enumerate(columns):
        if name in DEVICE_SOURCE_METADATA_COLUMNS:
            metadata_start = index
            break
    metadata = columns[metadata_start:]
    if metadata and metadata != DEVICE_SOURCE_METADATA_COLUMNS:
        raise ValueError(
            "devices_config.csv source metadata 必须完整且位于末尾："
            + ",".join(DEVICE_SOURCE_METADATA_COLUMNS)
        )
    has_source_metadata = metadata_start < len(columns)

    # Lazy import from sibling `devices_csv` with built-in fallback so isolated
    # single-file copies of `project_contract.py` in legacy tests never fail import.
    try:
        if __package__:
            from . import devices_csv as _devices_csv_mod
        else:
            import devices_csv as _devices_csv_mod
        body, body_phys, extension_start, ext_indices = (
            _devices_csv_mod.strip_registered_extension_columns_with_positions(
                columns, metadata_start,
            )
        )
        raw_base_indices = _devices_csv_mod.validate_base_prefix_positions(
            body, body_phys, min_base_columns=len(DEVICE_BASE_COLUMNS),
        )
    except ImportError:
        body, body_phys, extension_start, ext_indices = _fallback_strip_extensions_with_positions(
            columns, metadata_start,
        )
        raw_base_indices = _fallback_validate_base_prefix_positions(
            body, body_phys, min_base_columns=len(DEVICE_BASE_COLUMNS),
        )

    base_indices = MappingProxyType(raw_base_indices)
    config_method_index = ext_indices.get("config_method")
    sn_index = ext_indices.get("sn")

    if schema_version == 1:
        legacy_fixed = DEVICE_FIXED_COLUMNS[:-1]
        expected_prefix = DEVICE_BASE_COLUMNS + DEVICE_V1_VLAN_COLUMNS + legacy_fixed
        if body[:len(expected_prefix)] != expected_prefix:
            raise ValueError(
                "schema 1 devices_config.csv 固定列顺序无效"
            )
        v1_vlan_phys = body_phys[len(DEVICE_BASE_COLUMNS) : len(DEVICE_BASE_COLUMNS) + len(DEVICE_V1_VLAN_COLUMNS)]
        if v1_vlan_phys != tuple(range(v1_vlan_phys[0], v1_vlan_phys[0] + len(DEVICE_V1_VLAN_COLUMNS))):
            raise ValueError(
                "devices_config.csv 的 VLAN v1 字段组内部禁止插入扩展列"
            )
        v1_vlan_map = MappingProxyType({
            name: v1_vlan_phys[idx]
            for idx, name in enumerate(V1_VLAN_INDEX_NAMES)
        })
        log_fixed_start = len(DEVICE_BASE_COLUMNS) + len(DEVICE_V1_VLAN_COLUMNS)
        evpn_start = len(expected_prefix)
        fixed_columns = legacy_fixed
        if body[evpn_start:evpn_start + 1] == ("vrl",):
            fixed_columns = DEVICE_FIXED_COLUMNS
            evpn_start += 1
        fixed_map = MappingProxyType({
            name: body_phys[log_fixed_start + offset]
            for offset, name in enumerate(fixed_columns)
        })
        evpn_starts = _repeated_physical_group_starts(
            body, body_phys, evpn_start, len(body),
            DEVICE_V1_EVPN_COLUMNS, "EVPN v1", allow_empty=False,
        )
        return DeviceCsvLayout(
            schema_version=1,
            vlan_group_starts=(v1_vlan_phys[1],),
            fixed_start=body_phys[log_fixed_start],
            evpn_group_starts=evpn_starts,
            metadata_start=metadata_start,
            fixed_columns=fixed_columns,
            config_method_index=config_method_index,
            sn_index=sn_index,
            extension_start=extension_start,
            extension_indices=MappingProxyType(ext_indices),
            base_indices=base_indices,
            v1_vlan_indices=v1_vlan_map,
            _fixed_index_map=fixed_map,
            has_source_metadata=has_source_metadata,
        )

    try:
        log_fixed_start = body.index(DEVICE_FIXED_COLUMNS[0], len(DEVICE_BASE_COLUMNS))
    except ValueError as exc:
        raise ValueError("schema 2 devices_config.csv 缺少 bgp_asn 固定列") from exc
    log_fixed_end = log_fixed_start + len(DEVICE_FIXED_COLUMNS)
    if body[log_fixed_start:log_fixed_end] != DEVICE_FIXED_COLUMNS:
        raise ValueError(
            "schema 2 devices_config.csv 固定列必须为："
            + ",".join(DEVICE_FIXED_COLUMNS)
        )
    if "terminal_l2_ports" in body:
        raise ValueError(
            "schema 2 devices_config.csv 不再支持 terminal_l2_ports；"
            "终端二层 STP 由生成器按接口角色自动处理"
        )
    evpn_start = log_fixed_end
    vlan_starts = _repeated_physical_group_starts(
        body, body_phys, len(DEVICE_BASE_COLUMNS), log_fixed_start,
        DEVICE_V2_VLAN_COLUMNS, "普通 VLAN v2", allow_empty=True,
    )
    fixed_map = MappingProxyType({
        name: body_phys[log_fixed_start + offset]
        for offset, name in enumerate(DEVICE_FIXED_COLUMNS)
    })
    evpn_starts = _repeated_physical_group_starts(
        body, body_phys, evpn_start, len(body),
        DEVICE_V2_EVPN_COLUMNS, "EVPN v2", allow_empty=True,
    )
    return DeviceCsvLayout(
        schema_version=2,
        vlan_group_starts=vlan_starts,
        fixed_start=body_phys[log_fixed_start],
        evpn_group_starts=evpn_starts,
        metadata_start=metadata_start,
        config_method_index=config_method_index,
        sn_index=sn_index,
        extension_start=extension_start,
        extension_indices=MappingProxyType(ext_indices),
        base_indices=base_indices,
        _fixed_index_map=fixed_map,
        has_source_metadata=has_source_metadata,
    )


def require_device_csv_row_width(
    row: object, header_width: int, schema_version: int, *, lineno: int | None = None,
) -> None:
    """Require exact positional row width for schema v2.

    V1 keeps its historical tolerance for omitted trailing empty cells.  V2
    uses repeated positional groups, so accepting a short or over-wide row
    could silently move a value into the wrong VLAN/EVPN group.
    """
    if schema_version != 2:
        return
    if not isinstance(row, (list, tuple)):
        raise ValueError("devices_config.csv 数据行必须是 sequence")
    actual = len(row)
    if actual != header_width:
        location = f"第 {lineno} 行" if lineno is not None else "数据行"
        raise ValueError(
            f"devices_config.csv {location}列数必须与 schema 2 表头完全一致："
            f"{actual} != {header_width}"
        )
ZTP_PREFIX_PUBLICATION_MARKER = ".ztp-prefix-publication.json"
_SAFE_ZTP_PREFIX = re.compile(
    r"/[A-Za-z0-9._~-]+(?:/[A-Za-z0-9._~-]+)*"
)
# Apache's static publication boundary reserves these physical/URL path
# components for management-server-only state.  Every producer and consumer
# of ztp_url_prefix must reject them up front; otherwise Apache would accept a
# prefix that can never serve the public bootstrap/config tree.
ZTP_PREFIX_RESERVED_SEGMENTS = frozenset({
    "day0-prepare", "status", "backup", "optimize",
})
ZTP_PREFIX_RESERVED_SEQUENCES = (
    ("monitor", "ztp-status"),
    ("config", "isc-dhcp-server"),
    ("config", "cumulus", "template"),
    ("config", "nvos", "template"),
)

# Offline analysis tools that never ship.  ibdiagnet-analyze-tool left this set with I-034
# (owner 2026-11-04): infiniband/monitor/post-collect.py runs it on the management server.
ANALYSIS_TOOL_NAMES: frozenset[str] = frozenset()
# tools/ subtrees the production flow runs on the management server (Ethernet and IB post-collect).
DEPLOYABLE_TOOL_SUBTREES = frozenset({"lldp-analyze-tool", "ibdiagnet-analyze-tool"})
# The non-code files of those subtrees that ship with their code, one list for the upload package
# and sync (I-034).  port_profiles.csv leaves when G14-1 moves the port models into
# 02-port-mapping.log (owner 2026-11-04, plan B); the alias JSON leaves with G14-1's alias CSV.
DEPLOYABLE_TOOL_DATA_FILES = frozenset({
    "tools/ibdiagnet-analyze-tool/config/port_profiles.csv",
    "tools/lldp-analyze-tool/04-lldp-device-aliases.json",
})
# Git-tracked P2P template links back into the analyzers.  Neither the upload package nor sync
# ships them (O9, owner 2026-11-07): the analyzers ship from tools/ themselves.
ANALYZER_TEMPLATE_LINKS = frozenset({
    "ztp/config/nvos/template/P2P/ibdiagnet-analyze-tool",
    "ztp/config/cumulus/template/P2P/lldp-analyze-tool",
})

# .venv and venv: a local Python virtual environment, e.g. beside an analyzer's requirements.txt, is
# development data like node_modules; the upload package, sync and the runner leave it (review A6).
NON_DEPLOYMENT_DIR_NAMES = frozenset({
    "test", "tests", "test_cases", "test-results", "__pycache__", ".pytest_cache",
    "node_modules", ".venv", "venv",
})
# tools/cabletracker: where the owner drops the current CableTracker project (2026-10-23; it may hold a
# downloaded online Issue Tracker and instance files). REQ7 copies its sync code with
# monitor/issue-tracker/update-engine.py; the directory itself never ships.
REFERENCE_ONLY_SUBTREES = frozenset({"monitor/cabletracker-main", "tools/cabletracker"})

# R-016 §4.2 step 4, §7: the temporary link setup renames over ACTIVE_PROJECT_POINTER.  Each host's
# own setup writes both; no package, sync, image or git carries them.
ACTIVE_PROJECT_POINTER_TMP_GLOB = "DAY0-Prepare/.activate-project.*.tmp"

# Image-only host state. Do not use this vocabulary to decide live transfers.
# Each pattern denies its entry AND descendants, including symlink objects;
# glob stars match one path component only. Dynamic producer families (keys,
# images, generated output and optimize samples) are denied as entire families.
IMAGE_MANIFEST_CARRIER = "infra/docker/deployment-source-manifest.json"
IMAGE_HOST_STATE_PATHS = frozenset(name for name, _target in runtime_link_specs()) | frozenset(
    PUBLISHED_RUNTIME_FILE_PATHS
) | frozenset({
    "infra/.logs.lock", "infra/.logs-migration.json",
    "infra/docker/infra-runtime.conf", "infra/docker/container.env",
    "infra/docker/desired-state.json", "infra/docker/runtime-state.json",
    "monitor/generate-monitor.log", "monitor/monitor.html", "ztp/.setup_manifest",
    "infiniband/bringup/xdr-upgrade/ib.csv",
    "infiniband/bringup/xdr-initial-setup/ib.csv",
    "infiniband/bringup/xdr-initial-setup/p2p.xlsx",
    "infiniband/bringup/ufm-setup-upgrade/ib.csv",
    "infiniband/bringup/ufm-setup-upgrade/p2p.xlsx",
    "tools/ibdiagnet-analyze-tool/99-output-p2p",
    "tools/lldp-analyze-tool/99-output-monitor",
    "tools/lldp-analyze-tool/99-output-p2p",
    ACTIVE_PROJECT_POINTER,
}) | frozenset(name + ".zip" for name in REFERENCE_ONLY_SUBTREES)
IMAGE_HOST_STATE_SUBTREES = frozenset({
    "Finished-projects", "ethernet/bringup", "infra/logs", "infiniband/bringup",
    "infiniband/publickey", "monitor/status", "nvlink/bringup",
    "ztp/backup", "ztp/config/cumulus/template/.claude", "ztp/config/publickey",
    "ztp/image", "tools/ibdiagnet-analyze-tool",
}) | frozenset(PUBLICKEY_DIRECTORIES) | REFERENCE_ONLY_SUBTREES  # v3.1.1 G12: all four key directories
IMAGE_HOST_STATE_DYNAMIC_PATTERNS = (
    "infra/.logs-migration.*",
    "ztp/config/isc-dhcp-server/dhcpd_*.hosts", "ztp/optimize/*-sample",
    ACTIVE_PROJECT_POINTER_TMP_GLOB,
)


def image_host_state_docker_patterns():
    """Generate final denials, checked byte-for-byte in all three ignore files."""
    patterns = sorted(IMAGE_HOST_STATE_PATHS | IMAGE_HOST_STATE_SUBTREES
                      | frozenset(IMAGE_HOST_STATE_DYNAMIC_PATTERNS))
    return tuple(rule for pattern in patterns for rule in (pattern, pattern + "/**"))


def is_image_host_state_path(relative_name):
    """Name-only predicate; never follow a live link or read project bytes."""
    parts = relative_name.split("/")
    for pattern in IMAGE_HOST_STATE_PATHS | IMAGE_HOST_STATE_SUBTREES | frozenset(IMAGE_HOST_STATE_DYNAMIC_PATTERNS):
        expected = pattern.split("/")
        if len(parts) >= len(expected) and all(fnmatch.fnmatchcase(value, glob)
                                              for value, glob in zip(parts, expected)):
            return True
    return False

ROOT_LOCAL_PLANNING_DIR_NAMES = frozenset({"outputs"})
FINISHED_PROJECT_ROOT_NAME = "Finished-projects"
FINISHED_HISTORY_DIR_NAME = "finished-history"
ROOT_TRANSFERABLE_DOCUMENT_NAMES = frozenset({
    "AGENTS.md",
    "PUBLIC_REPOSITORY.md",
    "SECURITY.md",
})
ROOT_DOCUMENT_SUFFIXES = frozenset({".md", ".markdown", ".log"})
LOCAL_METADATA_DIR_NAMES = frozenset({
    ".git", ".codex", ".agents", ".claude", ".ssh",
})
DEPLOYMENT_CODE_TREE_NAMES = frozenset({
    "infra", "ztp", "monitor", "ethernet", "infiniband", "nvlink",
})

# tools/ is primarily an entrypoint directory.  Top-level runtime source files
# are transferred; README files are documentation-only and always excluded.
# DEPLOYABLE_TOOL_SUBTREES lists the small runtime exception.
# Other subdirectories remain workstation-only analyzers, imports, or samples.
TOOLS_CODE_SUFFIXES = frozenset({".py", ".sh", ".js", ".cjs", ".mjs"})
WORKSTATION_ONLY_TOOLS = frozenset({"tools/monitor-loopback-proxy.py"})

MANUAL_BACKUP_PATTERNS = (
    "*_副本.*",
    "*_copy.*",
    "*_bak.*",
)


def path_disposition(path: PurePosixPath | str) -> str:
    """Classify one canonical workspace-relative path for deployment.

    The vocabulary is deliberately centralized so archive, transfer, image,
    and governance discovery cannot drift on reference-only or test data.
    """
    if not isinstance(path, (str, PurePosixPath)):
        raise TypeError("workspace path must be a string or PurePosixPath")
    raw = path if isinstance(path, str) else path.as_posix()
    if (
        not raw
        or "\x00" in raw
        or "\\" in raw
        or raw.startswith("/")
        or any(part in {"", ".", ".."} for part in raw.split("/"))
    ):
        raise ValueError(f"workspace path must be canonical and relative: {raw!r}")
    value = PurePosixPath(raw)
    parts = value.parts
    for subtree in REFERENCE_ONLY_SUBTREES:
        subtree_parts = PurePosixPath(subtree).parts
        if parts[:len(subtree_parts)] == subtree_parts:
            return "reference-only"
    if any(part in NON_DEPLOYMENT_DIR_NAMES for part in parts):
        return "nondeployment"
    return "production"


def validate_ztp_url_prefix(value: object) -> str:
    """Return a canonical Apache-reachable ZTP URL prefix.

    In addition to traversal-safe URL syntax, this rejects path components
    reserved by the Apache publication boundary.  Matching is case-insensitive
    and applies at every depth so a nested custom prefix cannot bypass the
    same policy that protects the real ``<HTTP_ROOT>/ztp`` tree.
    """
    prefix = str(value or "").strip().rstrip("/")
    if (
        not _SAFE_ZTP_PREFIX.fullmatch(prefix)
        or any(part in {".", ".."} for part in prefix.split("/"))
    ):
        raise ValueError(
            "common.mgmt.ztp.ztp_url_prefix 必须是安全绝对 URL path，"
            "只能包含字母、数字、/、-、_、.、~"
        )

    parts = tuple(part.casefold() for part in prefix.lstrip("/").split("/"))
    if (is_private_b_primary_escrow_path(prefix.lstrip("/"))
            or any(part in ZTP_PREFIX_RESERVED_SEGMENTS for part in parts)):
        raise ValueError(
            "common.mgmt.ztp.ztp_url_prefix 使用了 Apache 保留发布路径"
        )
    for reserved in ZTP_PREFIX_RESERVED_SEQUENCES:
        width = len(reserved)
        if any(parts[index:index + width] == reserved
               for index in range(len(parts) - width + 1)):
            raise ValueError(
                "common.mgmt.ztp.ztp_url_prefix 使用了 Apache 保留发布路径"
            )
    return prefix


def is_manual_backup_name(name: str) -> bool:
    """Identify common ad-hoc backup copies that are not deployment inputs."""
    folded = name.casefold()
    return any(fnmatch.fnmatch(folded, pattern.casefold())
               for pattern in MANUAL_BACKUP_PATTERNS)


def is_readme_name(name: str) -> bool:
    """Return whether *name* is a README document in any common extension."""
    return Path(name).name.casefold().startswith("readme")


def ztp_prefix_publication_relative(root: Path | str) -> PurePosixPath | None:
    """Return the load-owned custom ZTP publication link below *root*.

    The marker and link are management-server runtime, not deployable source.
    A present marker is an ownership boundary: malformed metadata, an unsafe
    path, a symlinked parent, or a conflicting leaf raises ``ValueError`` so
    callers fail closed instead of transferring an untrusted path.

    A valid marker may outlive a missing leaf after an interrupted operation;
    callers that intend to delete runtime state must additionally require the
    returned leaf to exist and revalidate it immediately before mutation.
    """
    workspace = Path(root).resolve(strict=True)
    marker = workspace / ZTP_PREFIX_PUBLICATION_MARKER
    if not os.path.lexists(marker):
        return None
    if marker.is_symlink() or not marker.is_file():
        raise ValueError(f"ZTP prefix marker is not a regular file: {marker}")
    try:
        payload = json.loads(marker.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"invalid ZTP prefix marker {marker}: {exc}") from exc
    if not isinstance(payload, dict):
        raise ValueError(f"ZTP prefix marker must contain an object: {marker}")
    schema_version = payload.get("schema_version")
    if isinstance(schema_version, bool) or schema_version != 1:
        raise ValueError("ZTP prefix marker schema_version must be 1")

    raw_prefix = payload.get("prefix")
    try:
        prefix = validate_ztp_url_prefix(raw_prefix)
    except ValueError as exc:
        raise ValueError(f"unsafe custom ZTP prefix: {raw_prefix!r}: {exc}") from exc
    if prefix == "/ztp":
        raise ValueError(f"unsafe custom ZTP prefix in marker: {prefix!r}")
    relative = PurePosixPath(prefix.lstrip("/"))
    if relative.parts[0] == "ztp":
        raise ValueError(f"custom ZTP prefix cannot be below /ztp: {prefix}")

    leaf = workspace.joinpath(*relative.parts)
    expected_target = workspace / "ztp"
    if expected_target.is_symlink() or not expected_target.is_dir():
        raise ValueError(f"ZTP runtime target is not a real directory: {expected_target}")
    if str(payload.get("path") or "") != str(leaf):
        raise ValueError("ZTP prefix marker prefix/path do not match this workspace")
    if str(payload.get("target") or "") != str(expected_target):
        raise ValueError("ZTP prefix marker target does not match this workspace")

    cursor = workspace
    for part in relative.parts[:-1]:
        cursor = cursor / part
        if cursor.is_symlink():
            raise ValueError(f"ZTP prefix parent must not be a symlink: {cursor}")
        if os.path.lexists(cursor) and not cursor.is_dir():
            raise ValueError(f"ZTP prefix parent is not a directory: {cursor}")
    if os.path.lexists(leaf):
        if not leaf.is_symlink():
            raise ValueError(f"managed ZTP prefix leaf is not a symlink: {leaf}")
        try:
            resolved = leaf.resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise ValueError(f"managed ZTP prefix symlink is invalid: {leaf}: {exc}") from exc
        if resolved != expected_target.resolve(strict=True):
            raise ValueError(
                f"managed ZTP prefix symlink has unexpected target: {leaf}"
            )
    return relative


def is_tools_deployable_file(path: PurePosixPath | str) -> bool:
    """Return whether a tools/ source file belongs on a management server."""
    value = PurePosixPath(path)
    if value.as_posix() in WORKSTATION_ONLY_TOOLS:
        return False
    if not value.parts or value.parts[0] != "tools":
        return False
    if len(value.parts) > 2:
        if value.parts[1] not in DEPLOYABLE_TOOL_SUBTREES:
            return False
        if any(part in {"node_modules", "99-output-p2p", "99-output-monitor"}
               for part in value.parts[2:]):
            return False
        if value.as_posix() in DEPLOYABLE_TOOL_DATA_FILES:
            return True
        return not is_readme_name(value.name) and (
            value.suffix.casefold() in TOOLS_CODE_SUFFIXES
        )
    if len(value.parts) != 2:
        return False
    return not is_readme_name(value.name) and (
        value.suffix.casefold() in TOOLS_CODE_SUFFIXES
    )


PRIVATE_B_PRIMARY_ESCROW_EXCLUDE_REASON = "private b-primary escrow state"


def is_private_b_primary_escrow_path(path: PurePosixPath | str) -> bool:
    """Reserve only the exact ASCII-insensitive workspace-root component."""
    parts = PurePosixPath(path).parts
    return bool(parts and parts[0].isascii()
                and parts[0].lower() == ".private-b-primary-escrows")


def assert_no_private_b_primary_escrow_root(root: Path) -> None:
    """Hold before forensic work if the reserved immediate root name exists."""
    try:
        descriptor = os.open(
            root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
            | getattr(os, "O_CLOEXEC", 0),
        )
        try:
            with os.scandir(descriptor) as entries:
                present = any(
                    is_private_b_primary_escrow_path(entry.name)
                    for entry in entries
                )
        finally:
            os.close(descriptor)
    except OSError:
        raise ValueError(
            "private b-primary escrow root admission unavailable; HOLD"
        ) from None
    if present:
        raise ValueError("private b-primary escrow root present; HOLD")


def transfer_exclude_reason(path: PurePosixPath | str) -> str | None:
    """Return why a workspace-relative path is not deployable, if applicable."""
    value = PurePosixPath(path)
    if is_private_b_primary_escrow_path(value):
        return PRIVATE_B_PRIMARY_ESCROW_EXCLUDE_REASON
    if value.as_posix() in WORKSTATION_ONLY_TOOLS:
        return "workstation-only tool"
    parts = value.parts
    if (
        len(parts) == 3
        and parts[0] == "DAY0-Prepare"
        and parts[2] in {
            REHYDRATE_RECEIPT_NAME,
            REHYDRATE_READY_NAME,
            REHYDRATE_COMMIT_NAME,
        }
    ):
        return "local finished-project restore control"
    if parts[:2] == PurePosixPath(ACTIVE_PROJECT_POINTER).parts or (
        len(parts) >= 2 and parts[0] == "DAY0-Prepare" and fnmatch.fnmatchcase(
            parts[1], PurePosixPath(ACTIVE_PROJECT_POINTER_TMP_GLOB).name,
        )
    ):
        return "active project pointer (host runtime)"
    if PROJECT_FILES_LINK_NAME in parts:
        return "project-files runtime link"
    if value.as_posix() in RETIRED_SETUP_LINKS:
        return "retired setup link"
    if (len(parts) >= 2 and parts[0] == "infra"
            and (parts[1] == ".logs.lock"
                 or parts[1].startswith(".logs-migration."))):
        return "private infra log migration state"
    disposition = path_disposition(path)
    if value.as_posix() in HELPER_INFO_RUNTIME_LINKS:
        return "local helper-info-collect output link"
    if parts and parts[0] == FINISHED_PROJECT_ROOT_NAME:
        return "finished project archive"
    if (
        len(parts) >= 3
        and parts[0] == "DAY0-Prepare"
        and parts[2] == FINISHED_HISTORY_DIR_NAME
    ):
        return "finished project history link"
    if disposition == "reference-only":
        return "reference-only input"
    if disposition == "nondeployment":
        return "test/development data"
    if parts and parts[0] in ROOT_LOCAL_PLANNING_DIR_NAMES:
        return "local workspace metadata/planning data"
    if any(
        part.casefold() in LOCAL_METADATA_DIR_NAMES
        or part.startswith(".codex_tmp")
        for part in parts
    ):
        return "local workspace metadata/planning data"
    if value == PurePosixPath("USER_MANUAL.md"):
        return "private operator documentation"
    if is_readme_name(value.name):
        return "README documentation"
    if (
        len(parts) == 1
        and value.suffix.casefold() in ROOT_DOCUMENT_SUFFIXES
        and value.name not in ROOT_TRANSFERABLE_DOCUMENT_NAMES
    ):
        return "local workspace metadata/planning data"
    if any(part in ANALYSIS_TOOL_NAMES for part in parts):
        return "offline analysis tool"
    if any(value.as_posix() == link or value.as_posix().startswith(link + "/")
           for link in ANALYZER_TEMPLATE_LINKS):
        return "analyzer template link"
    if any(part == ".DS_Store" or part.startswith("._") for part in parts):
        return "macOS metadata"
    if value.name.startswith("~$"):
        return "Office temporary file"
    if value.name.casefold().startswith("deprecated-"):
        return "deprecated input"
    if value.name == "infra-runtime.conf":
        return "host-specific infra runtime"
    if parts and parts[0] in DEPLOYMENT_CODE_TREE_NAMES and (
        value.suffix.casefold() in {".docx", ".pdf", ".xlsx"}
        or (
            value.suffix.casefold() == ".log"
            and parts[:3] == ("infiniband", "bringup", "ndr")
        )
    ):
        return "non-code reference artifact"
    if (
        len(parts) >= 3
        and parts[0:2] == ("infra", "docker")
        and value.name in {
            "container.env", ".env", "desired-state.json", "runtime-state.json",
        }
    ):
        return "host-specific container runtime"
    if value.name == ZTP_PREFIX_PUBLICATION_MARKER:
        return "host-specific ZTP prefix runtime"
    if value.suffix == ".pyc":
        return "Python cache"
    return None


def rsync_excludes() -> tuple[str, ...]:
    """Unanchored patterns shared by every sync-code job.

    ``outputs`` is deliberately absent because only the workspace-root
    planning directory has that meaning; each sync job has its own transfer
    root. Repository metadata names are unsafe at any depth and can therefore
    use shared basename patterns. ``sync-code.py`` additionally applies
    :func:`transfer_exclude_reason` to dynamically matched files.
    """
    return (
        ".DS_Store", "._*", "~$*", "DEPRECATED-*", "deprecated-*", "*.pyc", "*.bak",
        ".git/", ".codex/", ".agents/", ".claude/", ".[Ss][Ss][Hh]/",
        ".codex_tmp*/",
        "Finished-projects/", "finished-history/",
        "*_副本.*", "*_copy.*", "*_bak.*",
        "__pycache__/", ".pytest_cache/", "test/", "tests/", "test_cases/", "test-results/",
        "[Rr][Ee][Aa][Dd][Mm][Ee]*",
        "infra-runtime.conf", "container.env", ".env",
        "desired-state.json", "runtime-state.json",
        ".logs.lock", ".logs-migration.*",
        "**/project-files", "project-files", "project-files/",
        REHYDRATE_RECEIPT_NAME, REHYDRATE_READY_NAME, REHYDRATE_COMMIT_NAME,
        ZTP_PREFIX_PUBLICATION_MARKER,
    )


# Consumer-only authority: never accepts an unpublished LOAD candidate.
SELECTED_DHCP_OUTPUTS = (
    "dhcpd.conf", "dhcpd_eth.hosts", "dhcpd_ib.hosts", "dhcpd_nvl.hosts",
)


@dataclass(frozen=True)
class SelectedDhcpRelease:
    mode: str
    parent: Mapping
    parent_path: Path
    generation_dir: Path | None
    manifest_path: Path | None
    manifest: Mapping | None
    output_paths: Mapping
    output_hashes: Mapping
    binding: Mapping


def open_selected_dhcp_release(
    project: Path, *, expected_parent: Mapping | None = None,
    legacy_manifest: Path | None = None,
) -> SelectedDhcpRelease:
    """Read one committed DHCP generation with all namespace FDs held.

    A selector which exists but is unsafe, dangling or inconsistent never
    grants legacy fallback. Explicit legacy authority is confined to this
    project's canonical 99-output-dhcp, not a runtime compatibility alias.
    Root/project owners come from held inodes, not the reader's EUID.
    No file, link, mode, receipt, installed state or service is changed.
    """
    # LOAD and other direct entrypoints import this module from tools/;
    # package consumers import tools.project_contract from its parent. Select
    # the sibling in the same namespace without catching dependency failures
    # or granting a repository-parent/cwd fallback.
    if __package__:
        from . import generation_report as authority
    else:
        import generation_report as authority

    project = Path(os.path.abspath(os.fspath(project)))
    if (project == Path("/") or not re.fullmatch(
            r"[A-Za-z0-9][A-Za-z0-9._-]*", project.name)):
        raise ValueError("selected release requires a safe project basename")
    for flag in ("O_DIRECTORY", "O_NOFOLLOW"):
        if not getattr(os, flag, 0):
            raise ValueError("platform lacks no-follow directory descriptors")
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    descriptors: list[int] = []
    held: list[dict] = []
    missing: list[tuple[int, str, Path]] = []
    records: dict[str, dict] = {}

    def identity(metadata):
        return authority.release_file_identity(metadata)

    def namespace_identity(metadata, *, governed):
        # release_file_identity's full order is dev/ino/mode/nlink/uid/gid/
        # size/mtime/ctime. A prefix of six accidentally includes nlink.
        # Exterior ancestors bind only inode/name and security metadata;
        # unrelated child mkdir must not be adopted as release authority.
        return identity(metadata) if governed else (
            metadata.st_dev, metadata.st_ino, metadata.st_mode,
            metadata.st_uid, metadata.st_gid,
        )

    def inspect(parent_fd, name):
        return os.stat(name, dir_fd=parent_fd, follow_symlinks=False)

    def hold_directory(parent_fd, name, path, *, governed):
        named = inspect(parent_fd, name)
        if not stat.S_ISDIR(named.st_mode):
            raise ValueError(f"no-follow directory required: {path}")
        descriptor = os.open(name, directory_flags, dir_fd=parent_fd)
        descriptors.append(descriptor)
        before = os.fstat(descriptor)
        if (namespace_identity(before, governed=governed)
                != namespace_identity(named, governed=governed)
                or not stat.S_ISDIR(before.st_mode)):
            raise ValueError(f"directory rebound before open: {path}")
        row = {"fd": descriptor, "parent": parent_fd, "name": name,
               "path": path, "identity": namespace_identity(before, governed=governed), "kind": "directory",
               "governed": governed}
        held.append(row)
        if governed:
            records[str(path)] = {"kind": "directory", "identity": list(row["identity"])}
        return descriptor

    def require_owner(metadata, path, *, ancestor=False):
        if metadata.st_uid not in trusted_owners:
            raise ValueError(f"release namespace owner is not trusted: {path}")
        if stat.S_ISLNK(metadata.st_mode):
            if metadata.st_nlink != 1:
                raise ValueError(f"release selector is not single-link: {path}")
        elif metadata.st_mode & 0o022:
            # Shared /tmp ancestors may be root-owned sticky directories.
            # Governed project/output/generation directories may never be.
            if not (ancestor and stat.S_ISDIR(metadata.st_mode)
                    and metadata.st_uid == root_uid
                    and metadata.st_mode & stat.S_ISVTX):
                raise ValueError(f"release authority is writable by other users: {path}")

    def hold_regular(parent_fd, name, path, limit, *, allow_empty=False):
        named = inspect(parent_fd, name)
        require_owner(named, path)
        if (not stat.S_ISREG(named.st_mode) or named.st_nlink != 1
                or named.st_size > limit or (not allow_empty and named.st_size <= 0)):
            raise ValueError(f"bounded single-link regular authority required: {path}")
        descriptor = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
                             | getattr(os, "O_CLOEXEC", 0), dir_fd=parent_fd)
        descriptors.append(descriptor)
        before = os.fstat(descriptor)
        if identity(before) != identity(named) or not stat.S_ISREG(before.st_mode):
            raise ValueError(f"release leaf rebound before open: {path}")
        row = {"fd": descriptor, "parent": parent_fd, "name": name,
               "path": path, "identity": identity(before), "kind": "file",
               "governed": True}
        held.append(row)
        chunks, remaining = [], limit + 1
        while remaining:
            part = os.read(descriptor, min(64 * 1024, remaining))
            if not part:
                break
            chunks.append(part)
            remaining -= len(part)
        payload = b"".join(chunks)
        if len(payload) > limit:
            raise ValueError(f"release leaf exceeds bound: {path}")
        if (identity(os.fstat(descriptor)) != row["identity"]
                or identity(inspect(parent_fd, name)) != row["identity"]):
            raise ValueError(f"release leaf changed during held read: {path}")
        records[str(path)] = {"kind": "file", "identity": list(row["identity"]),
                              "sha256": hashlib.sha256(payload).hexdigest()}
        return payload

    def absent(parent_fd, name, path):
        try:
            inspect(parent_fd, name)
        except FileNotFoundError:
            missing.append((parent_fd, name, path))
            records[str(path)] = {"kind": "missing"}
            return True
        return False

    def hold_selector(parent_fd, name, path):
        named = inspect(parent_fd, name)
        require_owner(named, path)
        if not stat.S_ISLNK(named.st_mode):
            raise ValueError("current selector must be a single-link symlink")
        # Linux O_PATH and Darwin O_SYMLINK hold the link inode, not its target.
        if getattr(os, "O_PATH", 0):
            flags = os.O_PATH | os.O_NOFOLLOW
        elif sys.platform == "darwin":
            # Darwin's public sys/fcntl.h defines this ABI flag, but CPython
            # does not expose it in every build. fstat below still requires
            # the held descriptor to denote the exact symlink inode.
            flags = os.O_RDONLY | getattr(os, "O_SYMLINK", 0x00200000)
        else:
            raise ValueError("platform lacks a no-follow symlink descriptor")
        descriptor = os.open(name, flags | getattr(os, "O_CLOEXEC", 0),
                             dir_fd=parent_fd)
        descriptors.append(descriptor)
        before = os.fstat(descriptor)
        if not stat.S_ISLNK(before.st_mode) or identity(before) != identity(named):
            raise ValueError("current selector rebound before hold")
        target = os.readlink(name, dir_fd=parent_fd)
        if re.fullmatch(r"generations/[0-9a-f]{20}", target) is None:
            raise ValueError("unsafe current selector target")
        row = {"fd": descriptor, "parent": parent_fd, "name": name,
               "path": path, "identity": identity(before), "kind": "selector",
               "target": target, "governed": True}
        held.append(row)
        records[str(path)] = {"kind": "selector", "identity": list(row["identity"]),
                              "target": target}
        return target

    try:
        root_fd = os.open("/", directory_flags)
        descriptors.append(root_fd)
        root_named = os.stat("/", follow_symlinks=False)
        root_metadata = os.fstat(root_fd)
        if namespace_identity(root_named, governed=False) != namespace_identity(root_metadata, governed=False):
            raise ValueError("filesystem root changed before hold")
        root_uid = root_metadata.st_uid
        held.append({"fd": root_fd, "parent": None, "name": "/",
                     "path": Path("/"), "identity": namespace_identity(root_metadata, governed=False),
                     "kind": "directory", "governed": False})
        current_fd, current_path = root_fd, Path("/")
        parts = project.parts[1:]
        for index, part in enumerate(parts):
            current_path = current_path / part
            current_fd = hold_directory(current_fd, part, current_path,
                                        governed=index == len(parts) - 1)
        project_fd = current_fd
        project_uid = os.fstat(project_fd).st_uid
        trusted_owners = {root_uid, project_uid}
        for row in held:
            require_owner(os.fstat(row["fd"]), row["path"],
                          ancestor=not row["governed"])
        output = project / "99-output-ztp"
        output_fd = hold_directory(project_fd, "99-output-ztp", output, governed=True)
        require_owner(os.fstat(output_fd), output)
        parent_path = output / "current-release.json"
        parent_payload = hold_regular(output_fd, "current-release.json",
                                      parent_path, authority.PARENT_LIMIT)
        parent = authority.decode_release_record(parent_payload, "current parent")
        authority.validate_parent_release_basis(parent, project.name)
        if expected_parent is not None and dict(expected_parent) != parent:
            raise ValueError("caller parent differs from selected current parent")
        status = "enabled" if parent["schema_version"] == 1 else parent["dhcp_status"]
        components = parent.get("components")
        if not isinstance(components, dict):
            raise ValueError("release parent components must be an object")
        selector = output / "current"
        generation = None
        generation_fd = None
        if not absent(output_fd, "current", selector):
            target = hold_selector(output_fd, "current", selector)
            if parent["schema_version"] != 2:
                raise ValueError("selected pinned generation requires schema 2")
            generations = output / "generations"
            generations_fd = hold_directory(output_fd, "generations", generations, governed=True)
            require_owner(os.fstat(generations_fd), generations)
            generation = output / target
            generation_fd = hold_directory(generations_fd, generation.name,
                                           generation, governed=True)
            require_owner(os.fstat(generation_fd), generation)
            frozen = hold_regular(generation_fd, "current-release.json",
                                  generation / "current-release.json", authority.PARENT_LIMIT)
            if generation.name != parent["release_id"] or frozen != parent_payload:
                raise ValueError("selector/generation/current parent differ")
            mode = "pinned"
        else:
            mode = "legacy"

        paths, hashes, manifest, manifest_path = {}, {}, None, None
        if status == "disabled":
            if "dhcp" in components:
                raise ValueError("disabled parent cannot bind DHCP component")
            if generation_fd is not None and not absent(
                    generation_fd, "dhcp", generation / "dhcp"):
                raise ValueError("disabled pinned generation contains DHCP authority")
            mode = "disabled"
        else:
            if generation_fd is not None:
                source = generation / "dhcp"
                source_fd = hold_directory(generation_fd, "dhcp", source, governed=True)
            else:
                legal_legacy = project / "99-output-dhcp/dhcp-release-manifest.json"
                if legacy_manifest is None or Path(legacy_manifest) != legal_legacy:
                    raise ValueError("explicit legacy authority must be this project's canonical DHCP output")
                source = legal_legacy.parent
                source_fd = hold_directory(project_fd, "99-output-dhcp", source, governed=True)
            require_owner(os.fstat(source_fd), source)
            child = components.get("dhcp")
            if not isinstance(child, dict):
                raise ValueError("enabled parent lacks DHCP child")
            manifest_path = source / "dhcp-release-manifest.json"
            payload = hold_regular(source_fd, manifest_path.name, manifest_path,
                                   4 * 1024 * 1024)
            manifest = authority.decode_release_record(payload, "DHCP manifest")
            if (hashlib.sha256(payload).hexdigest() != child.get("manifest_sha256")
                    or manifest.get("release_id") != child.get("release_id")
                    or any(manifest.get(key, "all") != parent.get(key, "all")
                           for key in ("deployment_scope", "switch_scope"))):
                raise ValueError("DHCP child identity/hash/scope differs from parent")
            outputs = manifest.get("outputs")
            if not isinstance(outputs, dict) or set(outputs) != set(SELECTED_DHCP_OUTPUTS):
                raise ValueError("DHCP output inventory is incomplete or extended")
            if mode == "pinned" and set(os.listdir(source_fd)) != (
                    set(SELECTED_DHCP_OUTPUTS) | {"dhcp-release-manifest.json"}):
                raise ValueError("pinned DHCP directory is incomplete or extended")
            for name in SELECTED_DHCP_OUTPUTS:
                record = outputs[name]
                expected = record.get("sha256") if isinstance(record, dict) else None
                if not isinstance(expected, str) or re.fullmatch(r"[0-9a-f]{64}", expected) is None:
                    raise ValueError(f"DHCP output hash is invalid: {name}")
                path = source / name
                payload = hold_regular(source_fd, name, path, 32 * 1024 * 1024,
                                       allow_empty=name != "dhcpd.conf")
                actual = hashlib.sha256(payload).hexdigest()
                if expected != actual:
                    raise ValueError(f"DHCP output hash drift: {name}")
                paths[name], hashes[name] = path, actual

        for row in held:
            descriptor_identity = namespace_identity(os.fstat(row["fd"]), governed=row["governed"])
            if row["parent"] is None:
                named = os.stat("/", follow_symlinks=False)
            else:
                named = inspect(row["parent"], row["name"])
            named_identity = namespace_identity(named, governed=row["governed"])
            # Full nine fields bind all governed project/parent/selector/leaf
            # authority. Outer ancestors retain dev/ino/mode/uid/gid without
            # treating unrelated child nlink/size/timestamp bookkeeping
            # creation as a change to this project's prepared release.
            if (descriptor_identity != row["identity"]
                    or named_identity != row["identity"]):
                raise ValueError(f"held release namespace changed: {row['path']}")
            require_owner(named, row["path"], ancestor=not row["governed"])
            if row["kind"] == "selector" and os.readlink(
                    row["name"], dir_fd=row["parent"]) != row["target"]:
                raise ValueError("current selector target changed")
        for parent_fd, name, path in missing:
            try:
                inspect(parent_fd, name)
            except FileNotFoundError:
                continue
            raise ValueError(f"absent release authority appeared during read: {path}")
        binding = {"record_type": "parent-selected-dhcp-v1", "mode": mode,
                   "project": str(project), "release_id": parent["release_id"],
                   "records": records}
        return SelectedDhcpRelease(
            mode, MappingProxyType(parent), parent_path, generation, manifest_path,
            MappingProxyType(manifest) if manifest is not None else None,
            MappingProxyType(paths), MappingProxyType(hashes), binding,
        )
    except (OSError, authority.GenerationReportError) as exc:
        raise ValueError(f"selected DHCP authority unavailable: {exc}") from exc
    finally:
        for descriptor in reversed(descriptors):
            os.close(descriptor)


def recheck_selected_dhcp_release(
    project: Path, expected_binding: Mapping, *, legacy_manifest: Path | None = None,
) -> SelectedDhcpRelease:
    """Reopen all held authority; never upgrade an old prepared qualification."""
    if (not isinstance(expected_binding, Mapping)
            or expected_binding.get("record_type") != "parent-selected-dhcp-v1"):
        raise ValueError("prepared selected DHCP authority is missing or invalid")
    selected = open_selected_dhcp_release(project, legacy_manifest=legacy_manifest)
    if selected.binding != dict(expected_binding):
        raise ValueError("prepared selected DHCP identity changed; repeat preflight")
    return selected


_SWITCH_SCOPE_COVERED_TYPES: Mapping[str, frozenset[str]] = MappingProxyType({
    "all": frozenset({"eth", "eth_spx", "spx", "spx_leaf", "spx_spine", "air", "ib", "nvl"}),
    "eth": frozenset({"eth", "eth_spx", "spx", "spx_leaf", "spx_spine", "air"}),
    "ib": frozenset({"ib"}),
    "nvl": frozenset({"nvl"}),
})
_ALL_SWITCH_TYPES: frozenset[str] = _SWITCH_SCOPE_COVERED_TYPES["all"]
_SAFE_CSV_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$")


def _iter_csv_records_skipping_comments(text: str):
    """Yield `('raw' | 'record', start_lineno, raw_slice, parsed_cells)` ignoring blank and `#` lines."""
    lines = text.splitlines(keepends=True)
    total = len(lines)
    idx = 0
    while idx < total:
        raw_line = lines[idx]
        if not raw_line.strip() or raw_line.lstrip().startswith("#"):
            yield ("raw", idx + 1, raw_line, [])
            idx += 1
            continue
        consumed = 0
        start_idx = idx

        def _gen():
            nonlocal consumed
            for pos in range(start_idx, total):
                consumed += 1
                yield lines[pos]

        start_lineno = start_idx + 1
        try:
            record = next(csv.reader(_gen()))
        except StopIteration:
            break
        except csv.Error as exc:
            raise ValueError(f"devices_config.csv 第 {start_lineno} 行 CSV 语法错误：{exc}") from exc
        step = max(consumed, 1)
        raw_slice = "".join(lines[start_idx : start_idx + step])
        idx += step
        if not record or all(not str(c or "").strip() for c in record):
            yield ("raw", start_lineno, raw_slice, [])
        else:
            yield ("record", start_lineno, raw_slice, record)


def _parse_domain_csv_header(raw_header: list[str]) -> dict[str, object]:
    raw_cols = tuple(str(c or "").strip().casefold() for c in raw_header)
    if not raw_cols:
        raise ValueError("devices_config.csv 表头为空")
    for idx, col in enumerate(raw_cols):
        if not col:
            raise ValueError(f"devices_config.csv 第 {idx + 1} 列表头名称不能为空")
    meta_start = len(raw_cols)
    for idx, name in enumerate(raw_cols):
        if name in DEVICE_SOURCE_METADATA_COLUMNS:
            meta_start = idx
            break
    try:
        if __package__:
            from . import devices_csv as _dcsv
        else:
            import devices_csv as _dcsv
        ext_names = set(_dcsv.REGISTERED_EXTENSION_COLUMNS)
    except ImportError:
        ext_names = {"config_method", "sn"}
    non_ext_len = sum(1 for c in raw_cols[:meta_start] if c not in ext_names)
    min_base = 7 if 7 <= non_ext_len < 11 else 11
    hdr_info = parse_device_base_header(raw_header, min_base_columns=min_base)
    body = hdr_info["body"]
    if min_base < 11 and body != DEVICE_BASE_COLUMNS[: len(body)]:
        raise ValueError(
            "devices_config.csv 基础列顺序必须为：" + ",".join(DEVICE_BASE_COLUMNS[: len(body)])
        )
    return hdr_info


def _pad_or_validate_domain_csv_row(
    raw_row: list[str],
    *,
    header_width: int,
    has_source_metadata: bool,
    lineno: int,
) -> list[str]:
    try:
        if __package__:
            from . import devices_csv as _dcsv
        else:
            import devices_csv as _dcsv
        return _dcsv.pad_or_validate_csv_row(
            raw_row,
            header_width=header_width,
            has_source_metadata=has_source_metadata,
            lineno=lineno,
        )
    except ImportError:
        actual = len(raw_row)
        if actual > header_width:
            raise ValueError(
                f"devices_config.csv 第 {lineno} 行列数超出表头（{actual} > {header_width}）"
            )
        if has_source_metadata and actual != header_width:
            raise ValueError(
                f"devices_config.csv 第 {lineno} 行含 source metadata 表头时列数必须等于表头"
            )
        padded = [str(c or "").strip() for c in raw_row]
        if len(padded) < header_width:
            padded.extend([""] * (header_width - len(padded)))
        return padded


def compute_devices_csv_domain_hashes(raw_bytes: bytes) -> dict[str, object]:
    """Compute dual-domain hashes (`devices_core_sha256` & `devices_identity_sha256`) for `02-devices_config.csv` (`R25-28`)."""
    if not isinstance(raw_bytes, (bytes, bytearray, memoryview)):
        raise ValueError("devices_config.csv raw_bytes must be bytes")
    data = bytes(raw_bytes)
    if b"\x00" in data:
        raise ValueError("devices_config.csv contains NUL byte")
    try:
        text = data.decode("utf-8-sig", errors="strict")
    except UnicodeDecodeError as exc:
        raise ValueError(f"devices_config.csv is not valid UTF-8: {exc}") from exc

    if __package__:
        from . import device_identity as _identity
    else:
        import device_identity as _identity

    records_iter = _iter_csv_records_skipping_comments(text)
    raw_header: list[str] | None = None
    for kind, _lineno, _raw_slice, cells in records_iter:
        if kind == "record":
            raw_header = cells
            break
    if raw_header is None:
        raise ValueError("devices_config.csv 为空（缺少表头）")

    hdr_info = _parse_domain_csv_header(raw_header)
    header_tuple: tuple[str, ...] = hdr_info["columns"]  # type: ignore[assignment]
    column_count = len(header_tuple)
    has_source_metadata = bool(hdr_info["has_source_metadata"])
    base_indices: Mapping[str, int] = hdr_info["base_indices"]  # type: ignore[assignment]
    ext_indices: Mapping[str, int] = hdr_info["extension_indices"]  # type: ignore[assignment]

    hostname_idx = base_indices["hostname"]
    type_idx = base_indices["type"]
    eth0_mac_idx = base_indices.get("eth0_mac")
    eth1_mac_idx = base_indices.get("eth1_mac")
    sn_idx = ext_indices.get("sn")
    identity_col_indices = frozenset(
        idx for idx in (sn_idx, eth0_mac_idx, eth1_mac_idx) if idx is not None
    )

    seen_full_hostnames: dict[str, tuple[int, str]] = {}
    seen_scoped_keys: dict[tuple[str, str], tuple[int, str]] = {}
    seen_macs: dict[str, tuple[int, str, str]] = {}
    seen_sns: dict[str, tuple[int, str]] = {}

    core_rows: list[tuple[int, tuple[str, ...]]] = []
    identity_rows: list[tuple[str, str, str, str, str]] = []
    identity_by_hostname: dict[str, dict[str, str]] = {}

    row_idx = 0
    for kind, lineno, _raw_slice, raw_row in records_iter:
        if kind != "record":
            continue
        row = _pad_or_validate_domain_csv_row(
            raw_row,
            header_width=column_count,
            has_source_metadata=has_source_metadata,
            lineno=lineno,
        )
        hostname = row[hostname_idx].strip()
        if not hostname or not _SAFE_CSV_HOSTNAME_RE.fullmatch(hostname):
            raise ValueError(f"devices_config.csv 第 {lineno} 行 hostname={hostname!r} 无效")
        norm_hostname = hostname.casefold()
        if norm_hostname in seen_full_hostnames:
            prev_ln, prev_hn = seen_full_hostnames[norm_hostname]
            raise ValueError(
                f"devices_config.csv 第 {lineno} 行 hostname {hostname!r} 与第 {prev_ln} 行 {prev_hn!r} 重复"
            )
        seen_full_hostnames[norm_hostname] = (lineno, hostname)

        norm_type = row[type_idx].strip().casefold()
        if not norm_type:
            raise ValueError(f"devices_config.csv 第 {lineno} 行 [{hostname}] type 不能为空")
        try:
            network = _identity.device_network_from_type(norm_type)
            scoped_key = _identity.scoped_short_key(network, hostname)
        except ValueError as exc:
            raise ValueError(f"devices_config.csv 第 {lineno} 行 [{hostname}] {exc}") from exc
        if scoped_key in seen_scoped_keys:
            prev_ln, prev_hn = seen_scoped_keys[scoped_key]
            raise ValueError(
                f"devices_config.csv 第 {lineno} 行 [{hostname}] 与第 {prev_ln} 行 [{prev_hn}] 在 {network} 网络域 short_key 重复"
            )
        seen_scoped_keys[scoped_key] = (lineno, hostname)

        raw_eth0_mac = row[eth0_mac_idx] if eth0_mac_idx is not None else ""
        raw_eth1_mac = row[eth1_mac_idx] if eth1_mac_idx is not None else ""
        raw_sn = row[sn_idx] if sn_idx is not None else ""
        try:
            norm_eth0_mac = _identity.normalize_mac(raw_eth0_mac)
            norm_eth1_mac = _identity.normalize_mac(raw_eth1_mac)
            norm_sn = _identity.normalize_sn(raw_sn, allow_empty=True)
        except ValueError as exc:
            raise ValueError(f"devices_config.csv 第 {lineno} 行 [{hostname}] {exc}") from exc

        for mac_col, mac_val in (("eth0_mac", norm_eth0_mac), ("eth1_mac", norm_eth1_mac)):
            if mac_val:
                prev_mac = seen_macs.get(mac_val)
                if prev_mac is not None:
                    prev_ln, prev_hn, prev_col = prev_mac
                    raise ValueError(
                        f"devices_config.csv 第 {lineno} 行 [{hostname}] {mac_col}={mac_val!r} "
                        f"全局唯一性冲突（首次在第 {prev_ln} 行 [{prev_hn}] {prev_col}）"
                    )
                seen_macs[mac_val] = (lineno, hostname, mac_col)

        if norm_sn:
            prev_sn = seen_sns.get(norm_sn)
            if prev_sn is not None:
                prev_ln, prev_hn = prev_sn
                raise ValueError(
                    f"devices_config.csv 第 {lineno} 行 [{hostname}] sn={norm_sn!r} "
                    f"全局唯一性冲突（首次在第 {prev_ln} 行 [{prev_hn}]）"
                )
            seen_sns[norm_sn] = (lineno, hostname)

        core_cells = tuple(
            row[col_i] for col_i in range(column_count) if col_i not in identity_col_indices
        )
        core_rows.append((row_idx, core_cells))
        id_tuple = (hostname, norm_type, norm_sn, norm_eth0_mac, norm_eth1_mac)
        identity_rows.append(id_tuple)
        single_id_sha = hashlib.sha256(canonical_collection_cycle_json(id_tuple)).hexdigest()
        identity_by_hostname[norm_hostname] = {
            "hostname": hostname,
            "type": norm_type,
            "sn": norm_sn,
            "eth0_mac": norm_eth0_mac,
            "eth1_mac": norm_eth1_mac,
            "identity_sha256": single_id_sha,
        }
        row_idx += 1

    devices_core_sha256 = hashlib.sha256(
        canonical_collection_cycle_json((header_tuple, core_rows))
    ).hexdigest()
    devices_identity_sha256 = hashlib.sha256(
        canonical_collection_cycle_json(identity_rows)
    ).hexdigest()
    return {
        "devices_core_sha256": devices_core_sha256,
        "devices_identity_sha256": devices_identity_sha256,
        "row_count": len(core_rows),
        "column_count": column_count,
        "identity_by_hostname": identity_by_hostname,
    }


def _read_sealed_generation_input(
    project: Path,
    release_id: str,
    input_name: str,
    *,
    max_bytes: int = 64 * 1024 * 1024,
) -> tuple[str, bytes | None]:
    """Safely read `<project>/99-output-ztp/generations/<release_id>/inputs/<input_name>` without following symlinks."""
    cursor = Path(project)
    for part in ("99-output-ztp", "generations", release_id, "inputs"):
        cursor = cursor / part
        try:
            st_dir = cursor.lstat()
        except FileNotFoundError:
            return ("missing", None)
        except OSError:
            return ("corrupt", None)
        if not stat.S_ISDIR(st_dir.st_mode):
            return ("corrupt", None)

    leaf_path = cursor / input_name
    try:
        named = leaf_path.lstat()
    except FileNotFoundError:
        return ("missing", None)
    except OSError:
        return ("corrupt", None)
    if (
        not stat.S_ISREG(named.st_mode)
        or named.st_nlink != 1
        or not 0 < named.st_size <= max_bytes
    ):
        return ("corrupt", None)

    flags = os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(leaf_path, flags)
    except FileNotFoundError:
        return ("missing", None)
    except OSError:
        return ("corrupt", None)
    try:
        before = os.fstat(fd)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_nlink != 1
            or (before.st_dev, before.st_ino, before.st_size) != (named.st_dev, named.st_ino, named.st_size)
        ):
            return ("corrupt", None)
        chunks: list[bytes] = []
        remaining = max_bytes + 1
        while remaining:
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        payload = b"".join(chunks)
        after = os.fstat(fd)
        if len(payload) > max_bytes or (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns) != (
            before.st_dev,
            before.st_ino,
            before.st_size,
            before.st_mtime_ns,
        ):
            return ("corrupt", None)
        return ("ok", payload)
    except OSError:
        return ("corrupt", None)
    finally:
        os.close(fd)


def verify_committed_global_yaml_equivalence(
    project: Path,
    parent: Mapping,
    current_global_bytes: bytes,
) -> tuple[bool, bool, str]:
    """Verify semantic equivalence of `01-global.yaml` against committed `parent` (`R25-28`).

    Returns `(equivalent, both_pure_monitor, reason)`.
    """
    if not isinstance(parent, Mapping) or not isinstance(
        current_global_bytes, (bytes, bytearray, memoryview)
    ):
        return (False, False, "invalid_input")
    raw_cur = bytes(current_global_bytes)
    if b"\x00" in raw_cur:
        return (False, False, "invalid_current_global_yaml")

    inputs = parent.get("inputs")
    expected_sha = inputs.get("global") if isinstance(inputs, Mapping) else None
    if not isinstance(expected_sha, str) or re.fullmatch(r"[0-9a-f]{64}", expected_sha) is None:
        return (False, False, "invalid_parent_global_hash")

    try:
        cur_doc = safe_load_global_yaml(raw_cur.decode("utf-8-sig", errors="strict"))
    except (UnicodeError, ValueError, yaml.YAMLError):
        return (False, False, "invalid_current_global_yaml")
    if not isinstance(cur_doc, Mapping):
        return (False, False, "invalid_current_global_yaml")
    try:
        detect_global_schema_version(dict(cur_doc))
        cur_dom = compute_global_yaml_domain_hashes(cur_doc)
    except ValueError:
        return (False, False, "invalid_current_global_yaml")

    cur_pure = is_pure_monitor_mode_doc(cur_doc)
    if parent.get("schema_version") == 2 and parent.get("dhcp_status") == "enabled":
        cur_pure = False

    actual_sha = hashlib.sha256(raw_cur).hexdigest()
    release_id = parent.get("release_id")
    valid_rel_id = isinstance(release_id, str) and re.fullmatch(r"[0-9a-f]{20}", release_id) is not None

    if actual_sha == expected_sha:
        if valid_rel_id:
            state, frozen_bytes = _read_sealed_generation_input(Path(project), str(release_id), "global")
            if state == "corrupt":
                return (False, False, "frozen_global_corrupt")
            if state == "ok" and (
                frozen_bytes is None or hashlib.sha256(frozen_bytes).hexdigest() != expected_sha
            ):
                return (False, False, "frozen_global_corrupt")
        return (True, cur_pure, "ok")

    if not valid_rel_id:
        return (False, False, "baseline_insufficient")

    state, frozen_bytes = _read_sealed_generation_input(Path(project), str(release_id), "global")
    if state == "missing":
        return (False, False, "baseline_insufficient")
    if (
        state != "ok"
        or frozen_bytes is None
        or b"\x00" in frozen_bytes
        or hashlib.sha256(frozen_bytes).hexdigest() != expected_sha
    ):
        return (False, False, "frozen_global_corrupt")

    try:
        old_doc = safe_load_global_yaml(frozen_bytes.decode("utf-8-sig", errors="strict"))
        if not isinstance(old_doc, Mapping):
            return (False, False, "frozen_global_corrupt")
        detect_global_schema_version(dict(old_doc))
        old_dom = compute_global_yaml_domain_hashes(old_doc)
    except (UnicodeError, ValueError, yaml.YAMLError):
        return (False, False, "frozen_global_corrupt")

    old_pure = is_pure_monitor_mode_doc(old_doc)
    both_pure = bool(old_pure and cur_pure)
    if cur_dom["ztp_delivery_sha256"] == old_dom["ztp_delivery_sha256"]:
        return (True, both_pure, "ok")
    return (False, both_pure, "ztp_delivery_drift")


def verify_pure_monitor_devices_csv_equivalence(
    project: Path,
    parent: Mapping,
    current_devices_bytes: bytes,
    *,
    both_pure_monitor: bool,
) -> dict[str, object]:
    """Verify pure-monitor `02-devices_config.csv` identity-only updates against sealed baseline (`R25-28`)."""
    if not both_pure_monitor:
        raise ValueError("devices CSV SHA-256 drift")
    if not isinstance(parent, Mapping):
        raise ValueError("devices CSV SHA-256 drift")
    if parent.get("schema_version") == 2 and parent.get("dhcp_status") != "disabled":
        raise ValueError("devices CSV SHA-256 drift")

    proj = Path(project)
    baseline_err = (
        f"baseline_insufficient: 缺少完整封存基准输入，请执行 "
        f"python3 -B DAY0-Prepare/11-load.py -p {proj.name} --no-upgrade 建立纯监控基准"
    )

    cur = compute_devices_csv_domain_hashes(current_devices_bytes)

    release_id = parent.get("release_id")
    inputs = parent.get("inputs")
    expected_dev_sha = inputs.get("devices") if isinstance(inputs, Mapping) else None
    if (
        not isinstance(release_id, str)
        or re.fullmatch(r"[0-9a-f]{20}", release_id) is None
        or not isinstance(expected_dev_sha, str)
        or re.fullmatch(r"[0-9a-f]{64}", expected_dev_sha) is None
    ):
        raise ValueError(baseline_err)

    parent_switch_scope = str(parent.get("switch_scope", "all") or "all").strip().casefold()
    covered_types = _SWITCH_SCOPE_COVERED_TYPES.get(parent_switch_scope)
    id_map: Mapping[str, Mapping[str, str]] = cur["identity_by_hostname"]  # type: ignore[assignment]
    csv_switch_types = {
        str(info["type"])
        for info in id_map.values()
        if str(info["type"]) in _ALL_SWITCH_TYPES
    }
    if covered_types is None or not csv_switch_types.issubset(covered_types):
        raise ValueError(baseline_err)

    state, frozen_dev_bytes = _read_sealed_generation_input(proj, release_id, "devices")
    if (
        state != "ok"
        or frozen_dev_bytes is None
        or hashlib.sha256(frozen_dev_bytes).hexdigest() != expected_dev_sha
    ):
        raise ValueError(baseline_err)

    exp = compute_devices_csv_domain_hashes(frozen_dev_bytes)
    if cur["devices_core_sha256"] != exp["devices_core_sha256"]:
        raise ValueError("devices CSV core configuration drift")
    return cur


def _project_identities_into_csv_bytes(
    raw_bytes: bytes,
    identity_by_hostname: Mapping[str, Mapping[str, object]],
) -> bytes:
    """Rewrite `(sn, eth0_mac, eth1_mac)` columns in `raw_bytes` using `identity_by_hostname` without disk writes."""
    text = raw_bytes.decode("utf-8-sig", errors="strict")
    records = list(_iter_csv_records_skipping_comments(text))
    header_seen = False
    hostname_idx = 0
    sn_idx: int | None = None
    eth0_mac_idx: int | None = None
    eth1_mac_idx: int | None = None

    out = io.StringIO()
    for kind, _lineno, raw_slice, cells in records:
        if kind != "record":
            out.write(raw_slice)
            continue
        if not header_seen:
            hdr_info = _parse_domain_csv_header(cells)
            base_indices: Mapping[str, int] = hdr_info["base_indices"]  # type: ignore[assignment]
            ext_indices: Mapping[str, int] = hdr_info["extension_indices"]  # type: ignore[assignment]
            hostname_idx = base_indices["hostname"]
            eth0_mac_idx = base_indices.get("eth0_mac")
            eth1_mac_idx = base_indices.get("eth1_mac")
            sn_idx = ext_indices.get("sn")
            header_seen = True
            out.write(raw_slice if raw_slice.endswith(("\n", "\r")) else raw_slice + "\n")
            continue

        norm_hn = cells[hostname_idx].strip().casefold() if hostname_idx < len(cells) else ""
        ident = identity_by_hostname.get(norm_hn)
        if ident is None:
            out.write(raw_slice if raw_slice.endswith(("\n", "\r")) else raw_slice + "\n")
            continue

        updated = list(cells)
        for col_idx, val_key in (
            (sn_idx, "sn"),
            (eth0_mac_idx, "eth0_mac"),
            (eth1_mac_idx, "eth1_mac"),
        ):
            if col_idx is None:
                continue
            new_val = str(ident.get(val_key) or "")
            if col_idx >= len(updated):
                if new_val:
                    updated.extend([""] * (col_idx + 1 - len(updated)))
                    updated[col_idx] = new_val
            else:
                updated[col_idx] = new_val

        line_ending = "\r\n" if raw_slice.endswith("\r\n") else "\n"
        row_buf = io.StringIO()
        csv.writer(row_buf, lineterminator=line_ending).writerow(updated)
        out.write(row_buf.getvalue())

    return out.getvalue().encode("utf-8")


class DispatchedIdentitySnapshot(dict):
    """Per-hostname dispatched identity snapshot carrying optional `devices_core_sha256`."""

    def __init__(
        self,
        entries: Mapping[str, Mapping[str, str]],
        *,
        devices_core_sha256: str | None = None,
        devices_identity_sha256: str | None = None,
    ) -> None:
        super().__init__({k: dict(v) for k, v in entries.items()})
        self.devices_core_sha256 = devices_core_sha256
        self.devices_identity_sha256 = devices_identity_sha256


class DispatchedDeviceFilterResult(tuple):
    """Tuple of unchanged dispatched hostnames supporting both sequence and `.unchanged` / `.changed` lookup."""

    unchanged: tuple[str, ...]
    changed: tuple[str, ...]
    changed_reasons: Mapping[str, str]

    def __new__(
        cls,
        unchanged: Iterable[str],
        changed: Iterable[str] = (),
        changed_reasons: Mapping[str, str] | None = None,
    ) -> "DispatchedDeviceFilterResult":
        unch_tuple = tuple(unchanged)
        obj = super().__new__(cls, unch_tuple)
        obj.unchanged = unch_tuple
        obj.changed = tuple(changed)
        obj.changed_reasons = MappingProxyType(dict(changed_reasons or {}))
        return obj

    def __getitem__(self, key: int | slice | str) -> object:
        if isinstance(key, str):
            if key == "unchanged":
                return self.unchanged
            if key == "changed":
                return self.changed
            if key == "changed_reasons":
                return self.changed_reasons
            raise KeyError(key)
        return super().__getitem__(key)


def _extract_csv_domains_from_source(
    source: object,
) -> tuple[Mapping[str, Mapping[str, str]], str | None, str | None]:
    if isinstance(source, SelectedReleaseInventory):
        dom = compute_devices_csv_domain_hashes(source.effective_payload)
        return (
            dom["identity_by_hostname"],  # type: ignore[return-value]
            str(dom["devices_core_sha256"]),
            str(dom["devices_identity_sha256"]),
        )
    if isinstance(source, (bytes, bytearray, memoryview)):
        dom = compute_devices_csv_domain_hashes(bytes(source))
        return (
            dom["identity_by_hostname"],  # type: ignore[return-value]
            str(dom["devices_core_sha256"]),
            str(dom["devices_identity_sha256"]),
        )
    if isinstance(source, (Path, os.PathLike, str)):
        if isinstance(source, str) and ("\n" in source or "\r" in source):
            dom = compute_devices_csv_domain_hashes(source.encode("utf-8"))
            return (
                dom["identity_by_hostname"],  # type: ignore[return-value]
                str(dom["devices_core_sha256"]),
                str(dom["devices_identity_sha256"]),
            )
        p = Path(source)
        csv_path = (p / "02-devices_config.csv") if p.is_dir() else p
        selected = release_inventory_for_csv(csv_path)
        payload = selected.effective_payload if selected is not None else csv_path.read_bytes()
        dom = compute_devices_csv_domain_hashes(payload)
        return (
            dom["identity_by_hostname"],  # type: ignore[return-value]
            str(dom["devices_core_sha256"]),
            str(dom["devices_identity_sha256"]),
        )
    if isinstance(source, Mapping):
        if "identity_by_hostname" in source and isinstance(source["identity_by_hostname"], Mapping):
            return (
                source["identity_by_hostname"],  # type: ignore[return-value]
                str(source["devices_core_sha256"]) if source.get("devices_core_sha256") else None,
                str(source["devices_identity_sha256"]) if source.get("devices_identity_sha256") else None,
            )
        return (source, None, None)  # type: ignore[return-value]
    raise TypeError(f"unsupported inventory_or_csv_bytes type: {type(source).__name__}")


def capture_dispatched_device_identities(
    inventory_or_csv_bytes: object,
    hostnames: Iterable[str] | None = None,
) -> DispatchedIdentitySnapshot:
    """Capture per-device `(hostname, type, sn, eth0_mac, eth1_mac, identity_sha256)` snapshot at dispatch (`R25-28`)."""
    if __package__:
        from . import device_identity as _identity
    else:
        import device_identity as _identity

    id_map, core_sha, id_sha = _extract_csv_domains_from_source(inventory_or_csv_bytes)
    if hostnames is None:
        return DispatchedIdentitySnapshot(
            id_map,
            devices_core_sha256=core_sha,
            devices_identity_sha256=id_sha,
        )

    captured: dict[str, Mapping[str, str]] = {}
    for raw_host in hostnames:
        cleaned = str(raw_host or "").strip()
        if not cleaned:
            raise ValueError("dispatched hostname cannot be empty")
        norm = cleaned.casefold()
        rec = id_map.get(norm)
        if rec is None:
            skey = _identity.short_key(cleaned)
            matches = [
                (k, v)
                for k, v in id_map.items()
                if _identity.short_key(str(v.get("hostname") or k)) == skey
            ]
            if len(matches) > 1:
                raise ValueError(f"ambiguous dispatched hostname: {cleaned!r}")
            if len(matches) == 1:
                norm, rec = matches[0]
        if rec is None:
            raise ValueError(f"unknown dispatched hostname not in inventory: {cleaned!r}")
        entry = dict(rec)
        entry.setdefault("dispatched_as", cleaned)
        captured[norm] = entry

    return DispatchedIdentitySnapshot(
        captured,
        devices_core_sha256=core_sha,
        devices_identity_sha256=id_sha,
    )


def filter_unchanged_dispatched_devices(
    snapshot: Mapping[str, object],
    current_csv_bytes: object,
) -> DispatchedDeviceFilterResult:
    """Filter dispatched devices whose `(type, sn, eth0_mac, eth1_mac)` remained unchanged (`R25-28`).

    Rejects core CSV configuration drift fail-closed when `snapshot` carries
    `devices_core_sha256`, while filtering out individual RMA-replaced devices
    whose identity changed mid-flight so unaffected devices still publish.
    """
    if not isinstance(snapshot, Mapping):
        raise ValueError("snapshot must be a mapping")
    snap_entries: Mapping[str, Mapping[str, object]]
    if "identity_by_hostname" in snapshot and isinstance(snapshot["identity_by_hostname"], Mapping):
        snap_entries = snapshot["identity_by_hostname"]  # type: ignore[assignment]
    elif "devices" in snapshot and isinstance(snapshot["devices"], Mapping):
        snap_entries = snapshot["devices"]  # type: ignore[assignment]
    else:
        snap_entries = snapshot  # type: ignore[assignment]

    cur_id_map, cur_core_sha, _cur_id_sha = _extract_csv_domains_from_source(current_csv_bytes)
    snap_core_sha = getattr(snapshot, "devices_core_sha256", None) or (
        snapshot.get("devices_core_sha256") if "identity_by_hostname" in snapshot else None
    )
    if (
        isinstance(snap_core_sha, str)
        and snap_core_sha
        and cur_core_sha is not None
        and cur_core_sha != snap_core_sha
    ):
        raise ValueError("devices CSV core configuration drift")

    unchanged: list[str] = []
    changed: list[str] = []
    reasons: dict[str, str] = {}
    for norm_key, raw_rec in snap_entries.items():
        if not isinstance(raw_rec, Mapping):
            raise ValueError(f"invalid snapshot entry for {norm_key!r}")
        lookup_key = str(norm_key).strip().casefold()
        out_name = str(raw_rec.get("dispatched_as") or raw_rec.get("hostname") or norm_key)
        cur_rec = cur_id_map.get(lookup_key)
        if cur_rec is None:
            changed.append(out_name)
            reasons[out_name] = "removed"
            continue
        expected_id_sha = raw_rec.get("identity_sha256")
        if isinstance(expected_id_sha, str) and expected_id_sha:
            same = cur_rec.get("identity_sha256") == expected_id_sha
        else:
            same = all(
                str(cur_rec.get(field) or "") == str(raw_rec.get(field) or "")
                for field in ("type", "sn", "eth0_mac", "eth1_mac")
            )
        if same:
            unchanged.append(out_name)
        else:
            changed.append(out_name)
            reasons[out_name] = "identity_changed"

    return DispatchedDeviceFilterResult(unchanged, changed, reasons)


@dataclass(frozen=True)
class SelectedReleaseInventory:
    source_path: Path
    effective_path: Path
    release_id: str
    air_targets: Mapping
    binding: Mapping
    effective_payload: bytes = field(repr=False)
    identity_by_hostname: Mapping | None = None
    devices_identity_sha256: str | None = None


def open_release_inventory(project: Path) -> SelectedReleaseInventory:
    """Bind consumers to the committed effective CSV, not the upload CSV.

    Mutable report namespaces bind inode and security metadata, while parent,
    selector, sealed generation and CSV authorities retain all nine metadata
    fields and byte hashes. No existing damaged parent grants legacy fallback.
    """
    if __package__:
        from . import generation_report as authority
    else:
        import generation_report as authority
    project = Path(os.path.abspath(os.fspath(project)))
    if project == Path("/") or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", project.name):
        raise ValueError("release inventory requires a safe project basename")
    if not getattr(os, "O_DIRECTORY", 0) or not getattr(os, "O_NOFOLLOW", 0):
        raise ValueError("release inventory requires no-follow directory descriptors")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    descriptors, held, records = [], [], {}
    full = authority.release_file_identity
    def namespace(metadata):
        return (metadata.st_dev, metadata.st_ino, metadata.st_mode, metadata.st_uid, metadata.st_gid)
    def safe(metadata, path, *, outer=False):
        if metadata.st_uid not in owners:
            raise ValueError(f"inventory authority owner is not trusted: {path}")
        if metadata.st_mode & 0o022 and not (
                outer and stat.S_ISDIR(metadata.st_mode) and metadata.st_uid == 0
                and metadata.st_mode & stat.S_ISVTX):
            raise ValueError(f"inventory authority is writable by others: {path}")
    def directory(parent_fd, name, path, *, sealed=False, outer=False):
        named = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        if not stat.S_ISDIR(named.st_mode):
            raise ValueError(f"inventory requires a real directory: {path}")
        fd = os.open(name, flags, dir_fd=parent_fd)
        descriptors.append(fd)
        metadata = os.fstat(fd)
        identity = full(metadata) if sealed else namespace(metadata)
        if identity != (full(named) if sealed else namespace(named)):
            raise ValueError(f"inventory directory changed before hold: {path}")
        held.append((fd, parent_fd, name, path, identity, sealed, outer))
        records[str(path)] = {"kind": "sealed-directory" if sealed else "namespace", "identity": list(identity)}
        return fd
    def leaf(parent_fd, name, path, *, limit=64 * 1024 * 1024, mode=None):
        named = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        safe(named, path)
        if (not stat.S_ISREG(named.st_mode) or named.st_nlink != 1
                or not 0 < named.st_size <= limit
                or (mode is not None and stat.S_IMODE(named.st_mode) != mode)):
            raise ValueError(f"inventory requires a bounded single-link regular authority: {path}")
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
                     | getattr(os, "O_CLOEXEC", 0), dir_fd=parent_fd)
        descriptors.append(fd)
        metadata = os.fstat(fd)
        if full(metadata) != full(named):
            raise ValueError(f"inventory leaf changed before hold: {path}")
        held.append((fd, parent_fd, name, path, full(metadata), True, False))
        parts, remaining = [], limit + 1
        while remaining:
            part = os.read(fd, min(65536, remaining))
            if not part:
                break
            parts.append(part)
            remaining -= len(part)
        payload = b"".join(parts)
        if len(payload) > limit or full(os.fstat(fd)) != full(metadata):
            raise ValueError(f"inventory authority changed during read: {path}")
        records[str(path)] = {"kind": "leaf", "identity": list(full(metadata)),
                              "sha256": hashlib.sha256(payload).hexdigest()}
        return payload
    try:
        root_fd = os.open("/", flags)
        descriptors.append(root_fd)
        fd, path = root_fd, Path("/")
        for index, part in enumerate(project.parts[1:]):
            path = path / part
            fd = directory(fd, part, path, outer=index < len(project.parts) - 2)
        project_fd = fd
        owners = {os.fstat(root_fd).st_uid, os.fstat(project_fd).st_uid}
        output = project / "99-output-ztp"
        output_fd = directory(project_fd, output.name, output)
        parent_payload = leaf(output_fd, "current-release.json", output / "current-release.json", limit=authority.PARENT_LIMIT)
        parent = authority.decode_release_record(parent_payload, "inventory current parent")
        authority.validate_parent_release_basis(parent, project.name)
        if parent.get("validation") != "passed":
            raise ValueError("inventory parent validation is not passed")
        selector = output / "current"
        generation_fd = None
        inputs_fd = None
        try:
            selector_stat = os.stat("current", dir_fd=output_fd, follow_symlinks=False)
        except FileNotFoundError:
            records[str(selector)] = {"kind": "missing"}
        else:
            if not stat.S_ISLNK(selector_stat.st_mode) or selector_stat.st_nlink != 1:
                raise ValueError("inventory current selector must be a single-link symlink")
            target = os.readlink("current", dir_fd=output_fd)
            if target != "generations/" + parent["release_id"]:
                raise ValueError("inventory current selector differs from committed parent")
            records[str(selector)] = {"kind": "selector", "identity": list(full(selector_stat)), "target": target}
            generations_fd = directory(output_fd, "generations", output / "generations")
            generation_path = output / target
            generation_fd = directory(generations_fd, parent["release_id"], generation_path, sealed=True)
            if leaf(generation_fd, "current-release.json", generation_path / "current-release.json", limit=authority.PARENT_LIMIT) != parent_payload:
                raise ValueError("inventory frozen generation differs from current parent")

        source = project / "02-devices_config.csv"
        source_payload = leaf(project_fd, source.name, source)
        global_path = project / "01-global.yaml"
        global_payload = leaf(project_fd, global_path.name, global_path)

        both_pure_monitor = False
        if parent["inputs"].get("global") == hashlib.sha256(global_payload).hexdigest():
            try:
                cur_doc = safe_load_global_yaml(global_payload.decode("utf-8-sig", errors="strict"))
                if isinstance(cur_doc, Mapping):
                    both_pure_monitor = is_pure_monitor_mode_doc(cur_doc) and (
                        parent.get("schema_version") != 2 or parent.get("dhcp_status") == "disabled"
                    )
            except Exception:
                both_pure_monitor = False
        else:
            domain_ok = False
            try:
                cur_doc = safe_load_global_yaml(global_payload.decode("utf-8-sig", errors="strict"))
                if isinstance(cur_doc, Mapping):
                    cur_dom = compute_global_yaml_domain_hashes(cur_doc)
                    cur_pure = is_pure_monitor_mode_doc(cur_doc) and (
                        parent.get("schema_version") != 2 or parent.get("dhcp_status") == "disabled"
                    )
                    expected_ztp_dom = None
                    old_pure = False
                    if generation_fd is not None:
                        try:
                            inputs_fd = directory(generation_fd, "inputs", generation_path / "inputs", sealed=True)
                            frozen_global = leaf(inputs_fd, "global", generation_path / "inputs/global")
                            if hashlib.sha256(frozen_global).hexdigest() == parent["inputs"].get("global"):
                                old_doc = safe_load_global_yaml(frozen_global.decode("utf-8-sig", errors="strict"))
                                if isinstance(old_doc, Mapping):
                                    expected_ztp_dom = compute_global_yaml_domain_hashes(old_doc)["ztp_delivery_sha256"]
                                    old_pure = is_pure_monitor_mode_doc(old_doc)
                        except Exception:
                            expected_ztp_dom = None
                            old_pure = False
                    if not expected_ztp_dom:
                        expected_ztp_dom = parent.get("ztp_delivery_sha256")
                    if not expected_ztp_dom and isinstance(parent.get("global_domains"), dict):
                        expected_ztp_dom = parent["global_domains"].get("ztp_delivery_sha256")
                    if (
                        isinstance(expected_ztp_dom, str)
                        and expected_ztp_dom
                        and cur_dom["ztp_delivery_sha256"] == expected_ztp_dom
                    ):
                        domain_ok = True
                        both_pure_monitor = bool(old_pure and cur_pure)
            except Exception:
                domain_ok = False
            if not domain_ok:
                raise ValueError("inventory global input SHA-256 drift")

        projected_domains: dict[str, object] | None = None
        if parent["inputs"].get("devices") != hashlib.sha256(source_payload).hexdigest():
            if not both_pure_monitor:
                raise ValueError("inventory source CSV SHA-256 drift")
            if generation_fd is not None:
                try:
                    if inputs_fd is None:
                        inputs_fd = directory(generation_fd, "inputs", generation_path / "inputs", sealed=True)
                    leaf(inputs_fd, "devices", generation_path / "inputs/devices")
                except FileNotFoundError:
                    pass
            projected_domains = verify_pure_monitor_devices_csv_equivalence(
                project, parent, source_payload, both_pure_monitor=both_pure_monitor,
            )

        effective = source
        effective_payload = source_payload
        if "generated_inputs" in parent:
            generated = parent["generated_inputs"]
            if not isinstance(generated, dict) or set(generated) != {"effective_devices"}:
                raise ValueError("inventory generated inputs are invalid")
            value = generated["effective_devices"]
            if not isinstance(value, dict) or set(value) != {"path", "sha256"}:
                raise ValueError("inventory effective authority is invalid")
            raw = value["path"]
            if not isinstance(raw, str) or re.fullmatch(r"\.load-inventory-[A-Za-z0-9_-]+/02-devices_config\.csv", raw) is None:
                raise ValueError("inventory effective path is unsafe")
            effective = project / raw
            private_fd = directory(project_fd, effective.parent.name, effective.parent, sealed=True)
            if stat.S_IMODE(os.fstat(private_fd).st_mode) != 0o700:
                raise ValueError("inventory private directory requires mode 0700")
            payload = leaf(private_fd, effective.name, effective, mode=0o600)
            if value["sha256"] != hashlib.sha256(payload).hexdigest():
                raise ValueError("inventory effective CSV SHA-256 drift")
            effective_payload = payload

        projected_id_map: Mapping[str, Mapping[str, str]] | None = None
        if projected_domains is not None:
            projected_id_map = projected_domains["identity_by_hostname"]  # type: ignore[assignment]
            effective_payload = _project_identities_into_csv_bytes(
                effective_payload, projected_id_map,
            )

        inventory = parent.get("inventory")
        if not isinstance(inventory, list):
            raise ValueError("inventory parent target list is invalid")
        if __package__:
            from . import device_identity as _identity
        else:
            import device_identity as _identity
        targets = {}
        seen_full_hostnames = {}
        seen_full_ifaces = set()
        seen_scoped = {}
        for record in inventory:
            if not isinstance(record, dict) or not isinstance(record.get("hostname"), str):
                raise ValueError("inventory parent target identity is invalid")
            full_hn = record["hostname"].strip().casefold()
            skey = _identity.short_key(record["hostname"])
            if not full_hn or not skey:
                raise ValueError("inventory parent target identity is invalid")
            raw_type = record.get("type")
            if raw_type is not None and not isinstance(raw_type, str):
                raise ValueError("inventory parent target identity is invalid")
            norm_type = raw_type.strip().casefold() if isinstance(raw_type, str) else None
            raw_iface = record.get("interface")
            if raw_iface is not None and not isinstance(raw_iface, str):
                raise ValueError("inventory parent target identity is invalid")
            norm_iface = (
                raw_iface.strip().casefold()
                if isinstance(raw_iface, str) and raw_iface.strip()
                else None
            )
            scoped = None
            if raw_type is not None:
                try:
                    scoped = _identity.scoped_short_key(
                        _identity.device_network_from_type(raw_type), record["hostname"],
                    )
                except ValueError as exc:
                    raise ValueError("inventory parent target identity is invalid") from exc
            if full_hn in seen_full_hostnames:
                prev_type, prev_has_iface = seen_full_hostnames[full_hn]
                same_multinic = (
                    prev_type == norm_type
                    and prev_has_iface
                    and norm_iface is not None
                    and (full_hn, norm_iface) not in seen_full_ifaces
                )
                if not same_multinic:
                    if norm_type == "air" or prev_type == "air" or skey in targets:
                        raise ValueError("inventory parent has duplicate AIR target names")
                    if prev_type == norm_type and scoped is not None:
                        raise ValueError(f"inventory parent has duplicate {scoped[0]} target names")
                    raise ValueError(
                        f"inventory parent has duplicate target hostname: {record['hostname']}"
                    )
            else:
                seen_full_hostnames[full_hn] = (norm_type, norm_iface is not None)
            if norm_iface is not None:
                seen_full_ifaces.add((full_hn, norm_iface))
            if scoped is not None:
                if scoped in seen_scoped and seen_scoped[scoped] != full_hn:
                    if norm_type == "air" or skey in targets:
                        raise ValueError("inventory parent has duplicate AIR target names")
                    raise ValueError(f"inventory parent has duplicate {scoped[0]} target names")
                seen_scoped[scoped] = full_hn
            if record.get("type") == "air":
                if skey in targets and seen_scoped.get(("air", skey)) != full_hn:
                    raise ValueError("inventory parent has duplicate AIR target names")
                if skey in targets and norm_iface is None:
                    raise ValueError("inventory parent has duplicate AIR target names")
                rec_copy = dict(record)
                if projected_id_map is not None and record.get("identity_source") != "air_json":
                    proj_air = projected_id_map.get(full_hn)
                    if proj_air is None:
                        air_skey_matches = [
                            v for k, v in projected_id_map.items()
                            if v.get("type") == "air" and _identity.short_key(str(v.get("hostname") or k)) == skey
                        ]
                        if len(air_skey_matches) == 1:
                            proj_air = air_skey_matches[0]
                    if proj_air is not None:
                        rec_copy["eth0_mac"] = proj_air["eth0_mac"]
                        if "eth1_mac" in rec_copy or proj_air["eth1_mac"]:
                            rec_copy["eth1_mac"] = proj_air["eth1_mac"]
                        if "sn" in rec_copy or proj_air["sn"]:
                            rec_copy["sn"] = proj_air["sn"]
                        if "mac" in rec_copy:
                            rec_copy["mac"] = (
                                proj_air["eth1_mac"] if norm_iface == "eth1" else proj_air["eth0_mac"]
                            )
                        if "identity_state" in rec_copy:
                            rec_copy["identity_state"] = (
                                "managed" if (proj_air["eth0_mac"] or proj_air["sn"]) else "identity_pending"
                            )
                targets.setdefault(skey, MappingProxyType(rec_copy))

        eff_identity_map: Mapping | None = None
        eff_identity_sha: str | None = None
        try:
            eff_dom = (
                projected_domains
                if (projected_domains is not None and "generated_inputs" not in parent)
                else compute_devices_csv_domain_hashes(effective_payload)
            )
            eff_identity_map = MappingProxyType({
                k: MappingProxyType(dict(v))
                for k, v in eff_dom["identity_by_hostname"].items()  # type: ignore[union-attr]
            })
            eff_identity_sha = str(eff_dom["devices_identity_sha256"])
        except ValueError:
            if projected_domains is not None:
                raise

        for held_fd, parent_fd, name, held_path, identity, sealed, outer in held:
            named = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
            metadata = os.fstat(held_fd)
            safe(named, held_path, outer=outer)
            if (identity != (full(named) if sealed else namespace(named))
                    or identity != (full(metadata) if sealed else namespace(metadata))):
                raise ValueError(f"inventory authority changed during held read: {held_path}")
        try:
            current_stat = os.stat("current", dir_fd=output_fd, follow_symlinks=False)
        except FileNotFoundError:
            if records[str(selector)]["kind"] != "missing":
                raise ValueError("inventory selector disappeared during read")
        else:
            if (records[str(selector)]["kind"] != "selector"
                    or records[str(selector)]["identity"] != list(full(current_stat))
                    or records[str(selector)]["target"] != os.readlink("current", dir_fd=output_fd)):
                raise ValueError("inventory selector changed during read")
        binding: dict[str, object] = {
            "record_type": "selected-release-inventory-v1",
            "project": str(project),
            "release_id": parent["release_id"],
            "records": records,
        }
        if eff_identity_sha is not None:
            binding["devices_identity_sha256"] = eff_identity_sha
        return SelectedReleaseInventory(
            source,
            effective,
            parent["release_id"],
            MappingProxyType(targets),
            binding,
            effective_payload,
            identity_by_hostname=eff_identity_map,
            devices_identity_sha256=eff_identity_sha,
        )
    except (OSError, authority.GenerationReportError) as exc:
        raise ValueError(f"release inventory authority unavailable: {exc}") from exc
    finally:
        for fd in reversed(descriptors):
            os.close(fd)


def recheck_release_inventory(project: Path, expected_binding: Mapping) -> SelectedReleaseInventory:
    if not isinstance(expected_binding, Mapping) or expected_binding.get("record_type") != "selected-release-inventory-v1":
        raise ValueError("prepared inventory authority is invalid")
    selected = open_release_inventory(project)
    if selected.binding != dict(expected_binding):
        raise ValueError("prepared inventory authority changed; repeat preflight")
    return selected


def release_inventory_for_csv(csv_path: Path) -> SelectedReleaseInventory | None:
    """Resolve deployed CSV aliases; only absent parents use legacy readers."""
    def inventory_alias(slot, selected):
        if slot in {selected.source_path, selected.effective_path}:
            return True
        project = selected.source_path.parent
        if slot.parent != project or slot.name not in {"eth.csv", "ib.csv", "nvsw.csv", "bcm.csv", "spx.csv", "minerva.csv"}:
            return False
        if __package__:
            from . import inventory_subset
        else:
            import inventory_subset
        return inventory_subset.network_path(project, project, slot.name).resolve() == slot.resolve(strict=True)

    def committed_marker(project):
        for name in ("current-release.json", "current"):
            try:
                (project / "99-output-ztp" / name).lstat()
            except FileNotFoundError:
                continue
            except OSError as exc:
                raise ValueError(f"inventory committed authority cannot be inspected: {exc}") from exc
            return True
        return False
    logical = Path(os.path.abspath(os.fspath(csv_path)))
    logical_project = (logical.parent.parent if logical.parent.name.startswith(".load-inventory-")
                       else logical.parent)
    if committed_marker(logical_project):
        # A project's canonical input may not escape to an unrelated CSV and
        # erase an already present authority. Monitor's deployed aliases have
        # no parent here and are resolved to their real project below.
        canonical_project = logical_project.resolve(strict=True)
        selected = open_release_inventory(canonical_project)
        canonical_slot = canonical_project / logical.relative_to(logical_project)
        if not inventory_alias(canonical_slot, selected):
            raise ValueError("inventory alias is not the committed source/effective CSV")
        return selected
    path = Path(csv_path).resolve(strict=False)
    project = path.parent.parent if path.parent.name.startswith(".load-inventory-") else path.parent
    if not committed_marker(project):
        return None
    selected = open_release_inventory(project)
    if not inventory_alias(path, selected):
        raise ValueError("inventory alias is not the committed source/effective CSV")
    return selected


def topology_qualified_runtime_air_device(device: Mapping, air_json: Path | None) -> bool:
    """Admit unplanned runtime Cumulus only with one current topology MAC.

    Ubuntu BCM nodes may boot Cumulus in an AIR experiment. A DHCP identity
    alone (including unknown UFM) is observation, never a main ZTP target.
    """
    if (device.get("unbound_identity") is not True
            or device.get("managed_ztp") is not True
            or device.get("platform_family") != "cumulus" or air_json is None):
        return False
    mac = re.sub(r"[^0-9a-f]", "", str(device.get("mac") or "").casefold())
    if not re.fullmatch(r"[0-9a-f]{12}", mac):
        return False
    path = Path(air_json).resolve(strict=True)
    before = path.lstat()
    if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
            or not 0 < before.st_size <= 64 * 1024 * 1024 or before.st_mode & 0o022):
        raise ValueError("runtime inventory topology authority is unsafe")
    if __package__:
        from . import generation_report as authority
    else:
        import generation_report as authority
    identity = authority.release_file_identity(before)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0))
    try:
        if authority.release_file_identity(os.fstat(fd)) != identity:
            raise ValueError("runtime inventory topology changed before read")
        pieces, remaining = [], 64 * 1024 * 1024 + 1
        while remaining:
            piece = os.read(fd, min(65536, remaining))
            if not piece:
                break
            pieces.append(piece)
            remaining -= len(piece)
        payload = b"".join(pieces)
        if (len(payload) > 64 * 1024 * 1024
                or authority.release_file_identity(os.fstat(fd)) != identity
                or authority.release_file_identity(path.lstat()) != identity):
            raise ValueError("runtime inventory topology changed during read")
    finally:
        os.close(fd)
    topology = authority.decode_release_record(payload, "runtime inventory topology")
    content = topology.get("content", topology)
    nodes = content.get("nodes") if isinstance(content, dict) else None
    if not isinstance(nodes, dict):
        raise ValueError("runtime inventory topology nodes are invalid")
    matches = []
    for name, node in nodes.items():
        if not isinstance(node, dict):
            continue
        interfaces = node.get("management_interfaces")
        eth0 = interfaces.get("eth0") if isinstance(interfaces, dict) else None
        value = (eth0.get("mac_address") or eth0.get("mac")) if isinstance(eth0, dict) else ""
        if re.sub(r"[^0-9a-f]", "", str(value or "").casefold()) == mac:
            matches.append(name)
    return len(matches) == 1 and isinstance(matches[0], str) and bool(
        re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", matches[0]))


# IB-only source proposal: original named function/class bodies preserved; producer mappings extended above.
SETUP_CORE_IDENTITY_LINKS = (
    ("config/cumulus/template/01-global.yaml", "01-global.yaml", "global", False),
    ("config/cumulus/template/02-devices_config.csv", "02-devices_config.csv", "inventory", False),
    ("config/isc-dhcp-server/02-subnet_config.csv", "02-dhcp-subnet_config.csv", "DHCP subnet", False),
    ("status", "99-output-ztp", "status", True),
)

def parse_setup_manifest_layout(text):
    """Parse the existing setup text layout without filesystem IO/authority."""
    if not isinstance(text, str):
        raise ValueError("setup manifest text required")
    lines = text.splitlines()
    prefix = "# setup manifest — proj: "
    if not lines or not lines[0].startswith(prefix):
        raise ValueError("活动项目身份无效：setup manifest header 缺失")
    links = []
    seen = set()
    for value in lines[1:]:
        if not value or value in seen:
            raise ValueError("活动项目身份无效：setup manifest 含空行或重复链接")
        if not Path(value).is_absolute() or os.path.normpath(value) != value:
            raise ValueError(f"活动项目身份无效：manifest 链接不是规范绝对路径：{value}")
        seen.add(value)
        links.append(value)
    return lines[0][len(prefix):], tuple(links)

def _ibsw_mapping(value, label, allowed=None):
    if not isinstance(value, dict):
        raise ValueError(f"{label} must be mapping")
    if allowed is not None and set(value) - set(allowed):
        raise ValueError(f"{label} contains unsupported fields")
    return value

def _ibsw_version(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]+[.-][0-9]+[.-][0-9]+", value):
        raise ValueError("OS version must be a three-part string")
    year, release, build = map(int, re.split(r"[.-]", value))
    return f"{year}.{release:02d}.{build}"

def _ibsw_version_key(value):
    return tuple(map(int, value.split(".")))

def _ibsw_ssd_version(value):
    """Optional informational firmware target; never an installable package."""
    if type(value) is not str or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", value) is None:
        raise ValueError("SSD version must be a bounded literal string")
    return value

def _ibsw_file(value):
    if not isinstance(value, str) or value in {"", ".", ".."} or not re.fullmatch(r"[A-Za-z0-9._-]+", value):
        raise ValueError("file must be safe basename")
    return value

def _ibsw_root(value):
    if not isinstance(value, str) or not value.startswith("/") or value == "/":
        raise ValueError("package root must be explicit absolute directory")
    if "\\" in value or "\x00" in value or any(p in {"", ".", ".."} for p in value[1:].split("/")):
        raise ValueError("package root must be canonical absolute path")
    return value

def _ibsw_subdir(value):
    if not isinstance(value, str):
        raise ValueError("sub_dir must be string")
    if value and (value.startswith("/") or "\\" in value or "\x00" in value or any(p in {"", ".", ".."} for p in value.split("/"))):
        raise ValueError("sub_dir must be contained relative directory")
    return value

def _ibsw_ib(document):
    _ibsw_mapping(document, "global")
    switches = document.get("switches")
    if not isinstance(switches, list):
        raise ValueError("switches must be list")
    seen = set()
    ib = None
    for section in switches:
        if not isinstance(section, dict) or len(section) != 1:
            raise ValueError("switches entry must contain one family")
        family, config = next(iter(section.items()))
        if family in seen:
            raise ValueError("duplicate switch family")
        seen.add(family)
        _ibsw_mapping(config, f"switches.{family}")
        if family == "ib":
            ib = config
    return ib

def _ibsw_cpld_targets(file, action):
    if not file.endswith(".vme") or f"_{action}_" not in file:
        raise ValueError(f"CPLD {action} filename required")
    identifiers = re.findall(r"FUI[0-9]+", file)
    if len(identifiers) != 1:
        raise ValueError("one CPLD FUI required")
    pairs = re.findall(r"(CPLD[0-9]+)_(REV[0-9]+)", file)
    if not pairs:
        raise ValueError("CPLD ID/revision targets required")
    targets = {}
    for identifier, revision in pairs:
        if identifier in targets and targets[identifier] != revision:
            raise ValueError("conflicting revision for repeated CPLD ID")
        targets[identifier] = revision
    # Filename-derived targets are not proof of slot identity/compatibility.
    return identifiers[0], tuple(sorted(targets.items()))

@dataclass(frozen=True)
class IbBiosUpgradeSpec:
    """Normalized switches[].ib.upgrade.packages.bios contract (REQ-BIOS-AUTO).

    Supports all three valid combinations:
      1) auto_update: true + version (no package file);
      2) file + version (auto_update omitted or false);
      3) auto_update: true + file + version (auto_update first, file fallback).

    Preserves 3-tuple unpacking ``(file, version, sub_dir)`` for legacy callers
    when ``file`` is configured, while separating ``auto_update``, ``version``,
    ``file``, and ``sub_dir`` explicitly via attributes and mapping lookup.
    """

    version: str
    auto_update: bool = False
    file: str | None = None
    sub_dir: str = ""

    def as_tuple(self) -> tuple[str | None, str, str]:
        return (self.file, self.version, self.sub_dir)

    def to_dict(self) -> dict[str, object]:
        return {
            "auto_update": self.auto_update,
            "version": self.version,
            "file": self.file,
            "sub_dir": self.sub_dir,
        }

    def keys(self) -> tuple[str, ...]:
        return ("auto_update", "version", "file", "sub_dir")

    def get(self, key: str, default: object = None) -> object:
        return self.to_dict().get(key, default)

    def __contains__(self, key: object) -> bool:
        return isinstance(key, str) and key in {"auto_update", "version", "file", "sub_dir"}

    def __len__(self) -> int:
        return 3

    def __iter__(self):
        return iter((self.file, self.version, self.sub_dir))

    def __getitem__(self, key: int | slice | str) -> object:
        if isinstance(key, (int, slice)):
            return (self.file, self.version, self.sub_dir)[key]
        if isinstance(key, str):
            mapping = self.to_dict()
            if key in mapping:
                return mapping[key]
            raise KeyError(key)
        raise TypeError(f"unsupported IbBiosUpgradeSpec key type: {type(key).__name__}")


BiosUpgradeSpec = IbBiosUpgradeSpec


def normalize_ib_bios_package(raw: object) -> IbBiosUpgradeSpec:
    """Validate and normalize switches[].ib.upgrade.packages.bios (REQ-BIOS-AUTO)."""
    bios = _ibsw_mapping(raw, "bios", {"sub_dir", "file", "version", "auto_update"})
    if "auto_update" in bios:
        raw_auto = bios["auto_update"]
        if type(raw_auto) is not bool:
            raise ValueError("BIOS auto_update must be boolean")
        auto_update = raw_auto
    else:
        auto_update = False

    raw_version = bios.get("version")
    if type(raw_version) is not str or not raw_version or not raw_version.strip():
        raise ValueError("BIOS version must be non-empty string")
    if raw_version != raw_version.strip() or re.search(r"[\s\x00-\x1f\x7f]", raw_version):
        raise ValueError("BIOS version must not contain whitespace or control characters")
    if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", raw_version) is None:
        raise ValueError("BIOS version must be a bounded literal string")

    if "file" in bios:
        raw_file = bios["file"]
        if raw_file is None:
            if not auto_update:
                raise ValueError("BIOS requires non-empty file when auto_update is false")
            raise ValueError("BIOS file must be safe basename when specified")
        file: str | None = _ibsw_file(raw_file)
    else:
        if not auto_update:
            raise ValueError("BIOS requires non-empty file when auto_update is false")
        file = None

    sub_dir = _ibsw_subdir(bios.get("sub_dir", ""))
    return IbBiosUpgradeSpec(
        version=raw_version,
        auto_update=auto_update,
        file=file,
        sub_dir=sub_dir,
    )


_ibsw_bios = normalize_ib_bios_package


def _ibsw_validate_upgrade(ib, *, default_package_dir: str | None = None):
    final = _ibsw_version(ib.get("version"))
    upgrade = _ibsw_mapping(ib.get("upgrade"), "ib.upgrade", {"package_dir", "packages"})
    fallback_root = DEFAULT_IBSW_PACKAGE_DIR if default_package_dir is None else default_package_dir
    root = _ibsw_root(upgrade.get("package_dir", fallback_root))
    packages = _ibsw_mapping(upgrade.get("packages"), "packages", {"os", "bios", "cpld", "ssd"})
    validated = {}
    if "os" in packages:
        os = _ibsw_mapping(packages["os"], "os", {"sub_dir", "files"})
        subdir = _ibsw_subdir(os.get("sub_dir", ""))
        if not isinstance(os.get("files"), list) or not os["files"]:
            raise ValueError("OS files must be nonempty ordered list")
        entries, stages = [], []
        previous = None
        seen_versions, seen_files = set(), set()
        has_alternatives = False
        def os_entry(entry):
            _ibsw_mapping(entry, "os file", {"file", "version"})
            file = _ibsw_file(entry.get("file"))
            match = re.fullmatch(r"nvosv([0-9]+-[0-9]+-[0-9]+)amd64\.bin|nvos-amd64-([0-9]+\.[0-9]+\.[0-9]+)\.bin", file)
            inferred = _ibsw_version(next(part for part in match.groups() if part)) if match else None
            explicit = _ibsw_version(entry["version"]) if "version" in entry else None
            if inferred and explicit and inferred != explicit:
                raise ValueError("filename/explicit OS target conflict")
            version = inferred or explicit
            if not version:
                raise ValueError("OS path must be known and strictly increasing")
            return file, version, subdir
        for entry in os['files']:
            if isinstance(entry, dict) and 'alternatives' in entry:
                _ibsw_mapping(entry,'OS alternative stage',{'alternatives'})
                candidates=entry['alternatives']
                if not isinstance(candidates,list) or not 2 <= len(candidates) <= 64:
                    raise ValueError('OS alternative stage requires 2 to 64 ordered candidates')
                has_alternatives=True
            else:
                candidates=[entry]
            parsed=[os_entry(item) for item in candidates]
            keys=[_ibsw_version_key(item[1]) for item in parsed]
            if previous is not None and min(keys) <= previous:
                raise ValueError('OS path must be known and strictly increasing between stages')
            group=[]
            for item in parsed:
                if item[0] in seen_files or item[1] in seen_versions:
                    raise ValueError('duplicate OS filename or version across stages/candidates')
                seen_files.add(item[0]); seen_versions.add(item[1])
                group.append(len(entries)); entries.append(item)
            stages.append(tuple(group)); previous=max(keys)
        if len(stages[-1]) != 1 or entries[-1][1] != final:
            raise ValueError("OS last path node must equal ib.version")
        validated["os"] = tuple(entries)
        if has_alternatives:
            validated['os_stages']=tuple(stages)
    if "bios" in packages:
        validated["bios"] = normalize_ib_bios_package(packages["bios"])
    if "cpld" in packages:
        cpld = _ibsw_mapping(packages["cpld"], "cpld", {"sub_dir", "burn", "refresh"})
        subdir = _ibsw_subdir(cpld.get("sub_dir", ""))
        files = []
        for action in ("burn", "refresh"):
            entry = _ibsw_mapping(cpld.get(action), action, {"file"})
            file = _ibsw_file(entry.get("file"))
            files.append(file)
        burn = _ibsw_cpld_targets(files[0], "BURN")
        refresh = _ibsw_cpld_targets(files[1], "REFRESH")
        if burn != refresh:
            raise ValueError("CPLD BURN/REFRESH FUI and target sets must match")
        validated["cpld"] = (files[0], files[1], subdir, burn[1])
    if "ssd" in packages:
        ssd = _ibsw_mapping(packages["ssd"], "ssd", {"version", "file", "sub_dir"})
        # file/sub_dir are intentionally ignored: SSD has no package, source
        # resolution, upgrade action or scheduler entry in this tool.
        validated["ssd"] = _ibsw_ssd_version(ssd.get("version"))
    return final, root, validated

def validate_optional_ib_upgrade(document):
    """Canonical pure optional metadata validation, never package IO.

    No declaration means no extra whole-family validation: legacy raw globals
    and existing non-IB consumers keep their own contracts. Presence, not
    truthiness, admits a declared block so explicit null/empty/bad blocks fail.
    A malformed mapping-form switches container with a visible IB declaration
    is still sent to the strict declared-schema parser, never silently no-oped.
    """
    _ibsw_mapping(document, "global")
    switches = document.get("switches")
    entries = switches if isinstance(switches, list) else (switches,)
    declared = any(
        isinstance(entry, dict) and isinstance(entry.get("ib"), dict)
        and "upgrade" in entry["ib"]
        for entry in entries
    )
    if not declared:
        return None
    return _ibsw_validate_upgrade(_ibsw_ib(document))
