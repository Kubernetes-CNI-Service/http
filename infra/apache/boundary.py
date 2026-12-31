#!/usr/bin/env python3
"""Single-source Native Apache Alias allowlist renderer for HTTP-ZTP (.18 K4).

Generates `/etc/apache2/conf-enabled/http-ztp-public-boundary.conf` bound to a
dynamic `<HTTP_ROOT>` (e.g. `/home/<operator>/http` or `/srv/http-ztp`) without
setting `DocumentRoot` to the code tree.  Only explicit ZTP bootstrap/YAML/key/
image paths, local management APT packages, static Monitor HTML/report views,
and the three controlled Monitor CGI endpoints are published; everything else is
denied in both filesystem (`<Directory>`) and URL (`<LocationMatch>`) space.
"""

from __future__ import annotations

import argparse
import hashlib
from pathlib import Path, PurePosixPath
import posixpath
import re
import sys
from typing import Sequence

BOUNDARY_MARKER = "# HTTP-ZTP-PUBLIC-BOUNDARY-V2"
DEFAULT_ZTP_URL_PREFIX = "/ztp"
MONITOR_DATA_URI_REGEX = r"^/monitor/data/(summary\.json|[a-z0-9_]+-[0-9a-f]{16}\.bin)$"
CONTROL_REALM = "HTTP ZTP Monitor Control"
AUTH_USER_FILE = "/etc/http-ztp/control-users.htpasswd"
READONLY_USERS = ("nvis", "admin")
READWRITE_USERS = ("nvis",)
CONTROL_ENDPOINTS: tuple[tuple[str, str], ...] = (
    ("ztp-monitor", "/usr/lib/cgi-bin/ztp-monitor-control"),
    ("switch-collection", "/usr/lib/cgi-bin/switch-collection-control"),
    ("manual-ztp", "/usr/lib/cgi-bin/manual-ztp-control"),
)

_SAFE_HTTP_ROOT_RE = re.compile(r"\A/[A-Za-z0-9._+/-]+\Z")
_SAFE_PREFIX_SEGMENT_RE = re.compile(r"\A[A-Za-z0-9._-]+\Z")

ZTP_PREFIX_RESERVED_SEGMENTS = frozenset({
    "day0-prepare",
    "status",
    "backup",
    "optimize",
    "99-output-bringup",
    "99-output-monitor",
    "eth-status", "spx-status", "bcm-status", "minerva-status",
    "ib-status",
    "ufm-status",
    "nvsw-status",
})
ZTP_PREFIX_RESERVED_SEQUENCES = (
    ("monitor", "ztp-status"),
    ("config", "isc-dhcp-server"),
    ("config", "cumulus", "template"),
    ("config", "nvos", "template"),
)


def validate_http_root(http_root: Path | str) -> str:
    """Validate and normalize the dynamic Native HTTP tree root path."""
    raw = str(http_root or "").strip()
    if not raw.startswith("/") or "//" in raw and raw == "//":
        raise ValueError(f"HTTP root must be an absolute path: {http_root!r}")
    if not _SAFE_HTTP_ROOT_RE.fullmatch(raw):
        raise ValueError(f"HTTP root contains unsupported characters: {http_root!r}")
    parts = [part for part in raw.split("/") if part]
    if not parts or any(part in {".", ".."} for part in parts):
        raise ValueError(f"HTTP root must not be '/' or contain dot segments: {http_root!r}")
    normalized = posixpath.normpath("/" + "/".join(parts))
    if normalized == "/root" or normalized.startswith("/root/"):
        raise ValueError(
            f"HTTP root must not reside under /root ({normalized}); "
            "use /home/<operator>/http or /srv/http-ztp"
        )
    return normalized


def validate_ztp_url_prefix(value: object) -> str:
    """Validate `common.mgmt.ztp.ztp_url_prefix` against Apache reserved segments."""
    if value is None or value == "":
        return DEFAULT_ZTP_URL_PREFIX
    if not isinstance(value, str):
        raise ValueError("common.mgmt.ztp.ztp_url_prefix 必须是安全绝对 URL path")
    text = value.strip()
    if not text.startswith("/") or (len(text) > 1 and text.endswith("/")) or "//" in text:
        raise ValueError(f"common.mgmt.ztp.ztp_url_prefix 必须是安全绝对 URL path: {value!r}")
    if text == "/":
        raise ValueError("common.mgmt.ztp.ztp_url_prefix 不能为根路径 '/'")
    segments = text.split("/")[1:]
    for segment in segments:
        if segment in {"", ".", ".."} or not _SAFE_PREFIX_SEGMENT_RE.fullmatch(segment):
            raise ValueError(f"common.mgmt.ztp.ztp_url_prefix 含非法路径段: {value!r}")
    lowered = tuple(segment.casefold() for segment in segments)
    if any(segment in ZTP_PREFIX_RESERVED_SEGMENTS for segment in lowered):
        raise ValueError(f"common.mgmt.ztp.ztp_url_prefix 使用了 Apache 保留发布路径: {value!r}")
    for seq in ZTP_PREFIX_RESERVED_SEQUENCES:
        width = len(seq)
        for idx in range(len(lowered) - width + 1):
            if lowered[idx : idx + width] == seq:
                raise ValueError(
                    f"common.mgmt.ztp.ztp_url_prefix 使用了 Apache 保留发布路径: {value!r}"
                )
    return "/" + "/".join(segments)


def read_ztp_url_prefix_from_global(global_file: Path | str | None) -> str:
    """Read optional `common.mgmt.ztp.ztp_url_prefix` from a project's `01-global.yaml`."""
    if global_file is None:
        return DEFAULT_ZTP_URL_PREFIX
    path = Path(global_file)
    if not path.is_file():
        return DEFAULT_ZTP_URL_PREFIX
    import yaml

    document = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(document, dict):
        return DEFAULT_ZTP_URL_PREFIX
    common = document.get("common")
    mgmt = common.get("mgmt") if isinstance(common, dict) else None
    ztp = mgmt.get("ztp") if isinstance(mgmt, dict) else None
    raw_prefix = ztp.get("ztp_url_prefix") if isinstance(ztp, dict) else None
    return validate_ztp_url_prefix(raw_prefix)


def read_spx_bootstrap_from_global(global_file: Path | str | None) -> bool:
    """Return True when `01-global.yaml` declares a distinct `switches[].spx` section (`P1`)."""
    if global_file is None:
        return False
    path = Path(global_file)
    if not path.is_file():
        return False
    import yaml

    document = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(document, dict):
        return False
    switches = document.get("switches")
    if not isinstance(switches, list):
        return False
    return any(isinstance(entry, dict) and "spx" in entry for entry in switches)


def _active_ztp_prefixes(ztp_url_prefix: str) -> tuple[str, ...]:
    prefix = validate_ztp_url_prefix(ztp_url_prefix)
    if prefix == DEFAULT_ZTP_URL_PREFIX:
        return (DEFAULT_ZTP_URL_PREFIX,)
    return (DEFAULT_ZTP_URL_PREFIX, prefix)


def published_alias_entries(
    http_root: Path | str,
    *,
    ztp_url_prefix: str = DEFAULT_ZTP_URL_PREFIX,
    spx_bootstrap: bool = False,
) -> tuple[tuple[str, str, str], ...]:
    """Return ordered `(directive, url_pattern, filesystem_target)` entries."""
    root = validate_http_root(http_root)
    prefixes = _active_ztp_prefixes(ztp_url_prefix)
    entries: list[tuple[str, str, str]] = []
    for pfx in prefixes:
        entries.extend((
            ("Alias", f"{pfx}/ztp-bootstrap_oob.sh", f"{root}/ztp/ztp-bootstrap_oob.sh"),
            ("Alias", f"{pfx}/ztp-bootstrap_oobofoob.sh", f"{root}/ztp/ztp-bootstrap_oobofoob.sh"),
        ))
        if spx_bootstrap:
            entries.extend((
                ("Alias", f"{pfx}/ztp-bootstrap_spx_oob.sh", f"{root}/ztp/ztp-bootstrap_spx_oob.sh"),
                ("Alias", f"{pfx}/ztp-bootstrap_spx_oobofoob.sh", f"{root}/ztp/ztp-bootstrap_spx_oobofoob.sh"),
            ))
        entries.extend((
            ("Alias", f"{pfx}/ztp.json", f"{root}/ztp/ztp.json"),
            (
                "Alias",
                f"{pfx}/config/nvos/disable-password-hardening.nv",
                f"{root}/ztp/config/nvos/disable-password-hardening.nv",
            ),
            ("Alias", f"{pfx}/config/publickey/", f"{root}/ztp/config/publickey/"),
            ("Alias", f"{pfx}/config/cumulus/latest_yaml/", f"{root}/ztp/config/cumulus/latest_yaml/"),
            ("Alias", f"{pfx}/config/nvos/latest_yaml/", f"{root}/ztp/config/nvos/latest_yaml/"),
            ("Alias", f"{pfx}/image/cumulus/", f"{root}/ztp/image/cumulus/"),
            ("Alias", f"{pfx}/image/nvos/", f"{root}/ztp/image/nvos/"),
            ("Alias", f"{pfx}/image/", f"{root}/image/"),
            ("Alias", f"{pfx}/firmware/", f"{root}/firmware/"),
        ))
    entries.extend((
        ("Alias", "/image/", f"{root}/image/"),
        ("Alias", "/firmware/", f"{root}/firmware/"),
        ("Alias", "/apps/", f"{root}/apps/"),
        ("Alias", "/monitor/monitor.html", f"{root}/monitor/monitor.html"),
        ("AliasMatch", MONITOR_DATA_URI_REGEX, f"{root}/monitor/data/$1"),
        ("Alias", "/monitor/99-output-p2p/", f"{root}/monitor/99-output-p2p/"),
    ))
    for endpoint, target in CONTROL_ENDPOINTS:
        entries.append(("ScriptAliasMatch", f"^/monitor/control/{endpoint}$", target))
    entries.append((
        "ScriptAliasMatch",
        "^/cgi-bin/(ztp-monitor-control|switch-collection-control|manual-ztp-control)$",
        "/usr/lib/cgi-bin/$1",
    ))
    return tuple(entries)


def render_apache_public_boundary(
    http_root: Path | str,
    *,
    ztp_url_prefix: str = DEFAULT_ZTP_URL_PREFIX,
    spx_bootstrap: bool = False,
) -> str:
    """Render Native `/etc/apache2/conf-enabled/http-ztp-public-boundary.conf`."""
    root = validate_http_root(http_root)
    prefixes = _active_ztp_prefixes(ztp_url_prefix)
    escaped_root = re.escape(root)
    escaped_prefixes = "(?:" + "|".join(re.escape(pfx) for pfx in prefixes) + ")"

    alias_lines: list[str] = []
    for directive, url_pat, target in published_alias_entries(
        root, ztp_url_prefix=ztp_url_prefix, spx_bootstrap=spx_bootstrap,
    ):
        alias_lines.append(f'{directive} "{url_pat}" "{target}"')
    aliases_block = "\n".join(alias_lines)

    download = r"(?:image|firmware)/(?:[A-Za-z0-9_][A-Za-z0-9._+~-]*/)*[A-Za-z0-9_][A-Za-z0-9._+~-]*"
    allowed_uri_regex = (

        f"^(?!(?:"
        f"{escaped_prefixes}/(?:"
        r"ztp-bootstrap_oob\.sh|ztp-bootstrap_oobofoob\.sh|"
        r"ztp-bootstrap_spx_oob\.sh|ztp-bootstrap_spx_oobofoob\.sh|ztp\.json|"
        r"config/nvos/disable-password-hardening\.nv|"
        r"config/publickey/[A-Za-z0-9._-]+\.pub|"
        r"config/cumulus/latest_yaml/[A-Za-z0-9._-]+\.(?:yaml|mode|spx|id)|"
        r"config/nvos/latest_yaml/[A-Za-z0-9._-]+\.(?:yaml|mode|spx|id)|"
        f"{download}"
        r")$|"
        f"/{download}$|"
        r"/apps/ubuntu-(?:22\.04|24\.04|26\.04)/(?:amd64|arm64)/(?:Packages(?:\.gz)?|Release|InRelease|[A-Za-z0-9._+~:-]+\.deb)$|"
        r"/monitor(?:/|/monitor\.html|/data/(?:summary\.json|[a-z0-9_]+-[0-9a-f]{16}\.bin)|/99-output-p2p/(?:ethernet-lldpq\.svg|[A-Za-z0-9][A-Za-z0-9._-]*(?:-(?:lldpq|air)\.html|[A-Za-z0-9 ._-]*-topology-validation\.xlsx)))?$|"
        r"/(?:monitor/control/(?:ztp-monitor|switch-collection|manual-ztp)|cgi-bin/(?:ztp-monitor-control|switch-collection-control|manual-ztp-control))(?:/.*)?$"
        r"))"
    )

    return f'''# Managed by http/infra/infra-setup.py (infra/apache/boundary.py).
# Native dynamic Alias allowlist for HTTP_ROOT={root}
{BOUNDARY_MARKER}

# Close Ubuntu's default /var/www directory grant and deny the HTTP tree by default.
<Directory "/var/www">
    Options -Indexes
    AllowOverride None
    Require all denied
</Directory>

<Directory "{root}">
    Options -Indexes +FollowSymLinks
    AllowOverride None
    AcceptPathInfo Off
    Require all denied
</Directory>

# Explicit Alias / ScriptAliasMatch allowlist; the code tree is never published as a web root.
RedirectMatch 302 "^/monitor/?$" "/monitor/monitor.html"
{aliases_block}

# Unauthenticated ZTP bootstrap scripts, NVOS descriptor, hardening snippet, keys, YAMLs and images.
<Directory "{root}/ztp">
    Options -Indexes +FollowSymLinks
    AllowOverride None
    AcceptPathInfo Off
    Require all denied
    <FilesMatch "^(?:ztp-bootstrap_oob\\.sh|ztp-bootstrap_oobofoob\\.sh|ztp-bootstrap_spx_oob\\.sh|ztp-bootstrap_spx_oobofoob\\.sh|ztp\\.json)$">
        Require expr "%{{REQUEST_METHOD}} in {{ 'GET', 'HEAD' }}"
    </FilesMatch>
</Directory>

<Directory "{root}/ztp/config/nvos">
    Options -Indexes +FollowSymLinks
    AllowOverride None
    AcceptPathInfo Off
    Require all denied
    <Files "disable-password-hardening.nv">
        Require expr "%{{REQUEST_METHOD}} in {{ 'GET', 'HEAD' }}"
    </Files>
</Directory>

<Directory "{root}/ztp/config/publickey">
    Options -Indexes +FollowSymLinks
    AllowOverride None
    AcceptPathInfo Off
    Require all denied
    <FilesMatch "^[A-Za-z0-9._-]+\\.pub$">
        Require expr "%{{REQUEST_METHOD}} in {{ 'GET', 'HEAD' }}"
    </FilesMatch>
</Directory>

<Directory "{root}/ztp/config/cumulus/latest_yaml">
    Options -Indexes +FollowSymLinks
    AllowOverride None
    AcceptPathInfo Off
    Require all denied
    <FilesMatch "^[A-Za-z0-9._-]+\\.(?:yaml|mode|spx|id)$">
        Require expr "%{{REQUEST_METHOD}} in {{ 'GET', 'HEAD' }}"
    </FilesMatch>
</Directory>

<Directory "{root}/ztp/config/nvos/latest_yaml">
    Options -Indexes +FollowSymLinks
    AllowOverride None
    AcceptPathInfo Off
    Require all denied
    <FilesMatch "^[A-Za-z0-9._-]+\\.(?:yaml|mode|spx|id)$">
        Require expr "%{{REQUEST_METHOD}} in {{ 'GET', 'HEAD' }}"
    </FilesMatch>
</Directory>

<Directory "{root}/ztp/image/cumulus">
    Options -Indexes +FollowSymLinks
    AllowOverride None
    AcceptPathInfo Off
    Require all denied
    <FilesMatch "^[A-Za-z0-9_][A-Za-z0-9._+~-]*$">
        Require expr "%{{REQUEST_METHOD}} in {{ 'GET', 'HEAD' }}"
    </FilesMatch>
</Directory>

<Directory "{root}/ztp/image/nvos">
    Options -Indexes +FollowSymLinks
    AllowOverride None
    AcceptPathInfo Off
    Require all denied
    <FilesMatch "^[A-Za-z0-9_][A-Za-z0-9._+~-]*$">
        Require expr "%{{REQUEST_METHOD}} in {{ 'GET', 'HEAD' }}"
    </FilesMatch>
</Directory>

# Project-independent package trees. Only ordinary static downloads are public.
<Directory "{root}/image">
    Options -Indexes -FollowSymLinks -Includes
    AllowOverride None
    AcceptPathInfo Off
    Require all denied
    <FilesMatch "^[A-Za-z0-9_][A-Za-z0-9._+~-]*$">
        SetHandler default-handler
        ForceType application/octet-stream
        Require expr "%{{REQUEST_METHOD}} in {{ 'GET', 'HEAD' }}"
    </FilesMatch>
</Directory>

<Directory "{root}/firmware">
    Options -Indexes -FollowSymLinks -Includes
    AllowOverride None
    AcceptPathInfo Off
    Require all denied
    <FilesMatch "^[A-Za-z0-9_][A-Za-z0-9._+~-]*$">
        SetHandler default-handler
        ForceType application/octet-stream
        Require expr "%{{REQUEST_METHOD}} in {{ 'GET', 'HEAD' }}"
    </FilesMatch>
</Directory>

# Local management APT repository for Ubuntu 22.04/24.04/26.04 client hosts.
<Directory "{root}/apps">
    Options -Indexes
    AllowOverride None
    AcceptPathInfo Off
    Require all denied
</Directory>

<DirectoryMatch "^{escaped_root}/apps/ubuntu-(?:22\\.04|24\\.04|26\\.04)/(?:amd64|arm64)$">
    Options -Indexes
    AllowOverride None
    AcceptPathInfo Off
    Require all denied
    <FilesMatch "^(?:Packages(?:\\.gz)?|Release|InRelease|[A-Za-z0-9._+~:-]+\\.deb)$">
        Require expr "%{{REQUEST_METHOD}} in {{ 'GET', 'HEAD' }}"
    </FilesMatch>
</DirectoryMatch>

# Static Monitor dashboard, read-only domain bundles, and authenticated P2P diagrams / topology reports (nvis + read-only admin).
<LocationMatch "^(?:/monitor/?|/monitor/data/(summary\\.json|[a-z0-9_]+-[0-9a-f]{{16}}\\.bin))$">
    AuthType Basic
    AuthName "{CONTROL_REALM}"
    AuthBasicProvider file
    AuthUserFile {AUTH_USER_FILE}
    <RequireAll>
        Require user nvis admin
        Require expr "%{{REQUEST_METHOD}} in {{ 'GET', 'HEAD' }}"
    </RequireAll>
    Header always set Cache-Control "no-store"
</LocationMatch>

<Directory "{root}/monitor">
    Options -Indexes
    AllowOverride None
    AcceptPathInfo Off
    Require all denied
    <Files "monitor.html">
        AuthType Basic
        AuthName "{CONTROL_REALM}"
        AuthBasicProvider file
        AuthUserFile {AUTH_USER_FILE}
        <RequireAll>
            Require user nvis admin
            Require expr "%{{REQUEST_METHOD}} in {{ 'GET', 'HEAD' }}"
        </RequireAll>
        Header always set Cache-Control "no-store"
    </Files>
</Directory>

<Directory "{root}/monitor/data">
    Options -Indexes
    AllowOverride None
    AcceptPathInfo Off
    Require all denied
    <FilesMatch "^(?:summary\\.json|[a-z0-9_]+-[0-9a-f]{{16}}\\.bin)$">
        Require expr "%{{REQUEST_METHOD}} in {{ 'GET', 'HEAD' }}"
    </FilesMatch>
</Directory>

<Directory "{root}/monitor/99-output-p2p">
    Header always set Cache-Control "no-cache"
    Options -Indexes +FollowSymLinks
    AllowOverride None
    AcceptPathInfo Off
    Require all denied
    <FilesMatch "^(?:ethernet-lldpq\\.svg|[A-Za-z0-9][A-Za-z0-9._-]*-(?:lldpq|air)\\.html|[A-Za-z0-9][A-Za-z0-9 ._-]*-topology-validation\\.xlsx)$">
        AuthType Basic
        AuthName "{CONTROL_REALM}"
        AuthBasicProvider file
        AuthUserFile {AUTH_USER_FILE}
        <RequireAll>
            Require user nvis admin
            Require expr "%{{REQUEST_METHOD}} in {{ 'GET', 'HEAD' }}"
        </RequireAll>
        Header always set Cache-Control "no-store"
    </FilesMatch>
</Directory>

# Controlled Monitor CGI endpoints: nvis read-write, admin strictly GET/HEAD read-only.
<Directory "/usr/lib/cgi-bin">
    Options -Indexes +ExecCGI
    AllowOverride None
    Require all denied
    <FilesMatch "^(?:ztp-monitor-control|switch-collection-control|manual-ztp-control)$">
        AuthType Basic
        AuthName "{CONTROL_REALM}"
        AuthBasicProvider file
        AuthUserFile {AUTH_USER_FILE}
        <RequireAny>
            Require user nvis
            <RequireAll>
                Require user admin
                Require expr "%{{REQUEST_METHOD}} in {{ 'GET', 'HEAD' }}"
            </RequireAll>
        </RequireAny>
        SetEnv CONTROL_REQUIRE_AUTH 1
        SetEnv HTTP_ROOT "{root}"
        AcceptPathInfo Off
        Header always set Cache-Control "no-store"
    </FilesMatch>
</Directory>

<LocationMatch "^/(?:monitor/control/(?:ztp-monitor|switch-collection|manual-ztp)|cgi-bin/(?:ztp-monitor-control|switch-collection-control|manual-ztp-control))(?:/.*)?$">
    AuthType Basic
    AuthName "{CONTROL_REALM}"
    AuthBasicProvider file
    AuthUserFile {AUTH_USER_FILE}
    <RequireAny>
        Require user nvis
        <RequireAll>
            Require user admin
            Require expr "%{{REQUEST_METHOD}} in {{ 'GET', 'HEAD' }}"
        </RequireAll>
    </RequireAny>
    SetEnv CONTROL_REQUIRE_AUTH 1
    SetEnv HTTP_ROOT "{root}"
    AcceptPathInfo Off
    Header always set Cache-Control "no-store"
</LocationMatch>

# Default URL-space deny for every path outside the exact allowlist above.
<LocationMatch "{allowed_uri_regex}">
    Require all denied
</LocationMatch>

# Defense-in-depth URL-space denials for private state, *-status, 99-output-bringup, rotated logs and CSV/YAML inputs.
<LocationMatch "(?i)(?:^|/)(?:DAY0-Prepare|status|ztp-status|eth-status|spx-status|bcm-status|minerva-status|ib-status|ufm-status|nvsw-status|99-output-monitor|99-output-bringup|99-output-ztp|99-output-infra|99-output-dhcp|99-output-backup|collected|infra-status|backup|optimize|config/(?:isc-dhcp-server|cumulus/template|nvos/template))(?:/|$)">
    Require all denied
</LocationMatch>

<LocationMatch "(?i)(?:^|/)[^/]*(?:\\.(?:py|pyc|pyo|cgi)|\\.log(?:\\.[0-9]+)?(?:\\.gz)?)(?:/|$)">
    Require all denied
</LocationMatch>

<LocationMatch "(?i)(?:^|/)(?:[^/]*manifest[^/]*|current-release\\.json|\\.setup_manifest|\\.ztp-prefix-publication\\.json|\\.deployment\\.lock|\\.summary-publish\\.lock|\\.publish-journal\\.json|\\.bundle-generations\\.json|\\.[^/]+|state\\.json|[^/]*-switch-status\\.json)(?:/|$)">
    Require all denied
</LocationMatch>

<LocationMatch "(?i)(?:^|/)(?:01-global\\.yaml|02-devices_config\\.csv|02-dhcp-subnet_config\\.csv|04-device-aliases\\.csv|(?:eth|ib|nvsw)\\.csv|dhcpd(?:_[^/]*)?\\.(?:conf|hosts)|p2p-air\\.json|p2p\\.xlsx)(?:/|$)">
    Require all denied
</LocationMatch>
'''


def apache_public_boundary_sha256(
    http_root: Path | str,
    *,
    ztp_url_prefix: str = DEFAULT_ZTP_URL_PREFIX,
    spx_bootstrap: bool = False,
) -> str:
    """Return the exact SHA-256 hex digest of the rendered Native boundary policy."""
    payload = render_apache_public_boundary(
        http_root, ztp_url_prefix=ztp_url_prefix, spx_bootstrap=spx_bootstrap,
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _build_parser() -> argparse.ArgumentParser:
    default_root = Path(__file__).resolve().parents[2]
    parser = argparse.ArgumentParser(
        description="Render or hash the Native HTTP-ZTP Apache Alias allowlist configuration.",
        allow_abbrev=False,
    )
    parser.add_argument(
        "--http-root",
        default=str(default_root),
        help="Canonical absolute path to the HTTP-ZTP code tree root",
    )
    parser.add_argument(
        "--ztp-url-prefix",
        default=None,
        help="Explicit ZTP URL prefix (defaults to /ztp or --global-file value)",
    )
    parser.add_argument(
        "--global-file",
        default=None,
        help="Optional 01-global.yaml path to read common.mgmt.ztp.ztp_url_prefix",
    )
    parser.add_argument(
        "--spx-bootstrap",
        action="store_true",
        help="Include dedicated ztp-bootstrap_spx_*.sh Alias entries (auto-detected from --global-file)",
    )
    parser.add_argument(
        "--sha256",
        action="store_true",
        help="Print only the 64-character SHA-256 hex digest of the rendered policy",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        prefix = (
            validate_ztp_url_prefix(args.ztp_url_prefix)
            if args.ztp_url_prefix is not None
            else read_ztp_url_prefix_from_global(args.global_file)
        )
        spx_enabled = bool(args.spx_bootstrap) or read_spx_bootstrap_from_global(args.global_file)
        if args.sha256:
            sys.stdout.write(
                apache_public_boundary_sha256(
                    args.http_root, ztp_url_prefix=prefix, spx_bootstrap=spx_enabled,
                ) + "\n"
            )
        else:
            sys.stdout.write(
                render_apache_public_boundary(
                    args.http_root, ztp_url_prefix=prefix, spx_bootstrap=spx_enabled,
                )
            )
    except (OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
