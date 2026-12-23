#!/usr/bin/env python3
"""Fail closed when a Git publication candidate crosses the public boundary.

Only paths that Git would publish are inspected.  Before the first commit that
means index entries plus untracked, non-ignored files; in a clean checkout it
means tracked files.  Findings intentionally contain no matched credential
value, so this command is safe to run in CI logs.
"""

from __future__ import annotations

import argparse
import ast
import base64
from dataclasses import dataclass
import hashlib
import io
import ipaddress
import json
import os
from pathlib import Path, PurePosixPath
import posixpath
import re
import stat
import struct
import subprocess
import sys
import tokenize
from typing import Iterable, Sequence


MAX_BLOB_BYTES = 5 * 1024 * 1024

ZERO_BYTE_PLACEHOLDERS = frozenset(
    {
        "DAY0-Prepare/template/laptop.pub",
        "DAY0-Prepare/template/mgmt-server.pub",
    }
)

EMPTY_DIRECTORY_SENTINELS = frozenset(
    {
        "DAY0-Prepare/template/99-output-backup/.gitkeep",
        "DAY0-Prepare/template/99-output-dhcp/.gitkeep",
        "DAY0-Prepare/template/99-output-eth/.gitkeep",
        "DAY0-Prepare/template/99-output-ib_nvl/.gitkeep",
        "DAY0-Prepare/template/99-output-ib_nvl/bringup/ndr-upgrade-logs/.gitkeep",
        "DAY0-Prepare/template/99-output-ib_nvl/bringup/xdr-initial-setup-logs/.gitkeep",
        "DAY0-Prepare/template/99-output-ib_nvl/bringup/xdr-upgrade-logs/.gitkeep",
        # R-013 第 1 条 (owner 2026-11-03; v3.1.1 WP-8).
        "DAY0-Prepare/template/99-output-ib_nvl/bringup/ufm-setup-upgrade-logs/.gitkeep",
        "DAY0-Prepare/template/99-output-monitor/ethernet/.gitkeep",
        "DAY0-Prepare/template/99-output-monitor/infiniband/.gitkeep",
        "DAY0-Prepare/template/99-output-monitor/infiniband/ufm-ibdiagnet/.gitkeep",
        "DAY0-Prepare/template/99-output-monitor/infiniband/ufm-info/.gitkeep",
        "DAY0-Prepare/template/99-output-monitor/nvlink/.gitkeep",
        "DAY0-Prepare/template/99-output-infra/.gitkeep",
        "DAY0-Prepare/template/99-output-monitor/.gitkeep",
        "DAY0-Prepare/template/99-output-p2p/.gitkeep",
        "DAY0-Prepare/template/99-output-ztp/.gitkeep",
    }
)

EMPTY_DIRECTORY_SENTINEL_CONTENT = (
    b"# Retain this empty runtime-output skeleton in source checkouts.\n"
)

PUBLIC_RUNTIME_SKELETON_READMES = frozenset(
    {
        "apps/README.md",
        "firmware/README.md",
        "image/README.md",
    }
)

# REQ10B's tracked bridge points to the project-specific workspace link that
# setup creates.  That target contains operator input and must not be public.
SETUP_RUNTIME_BRIDGE = "infiniband/bringup/xdr-initial-setup/01-global.yaml"
SETUP_RUNTIME_BRIDGE_TARGET = "../../01-global.yaml"
SETUP_PUBLICKEY_BRIDGE = "infiniband/bringup/xdr-initial-setup/publickey"
SETUP_PUBLICKEY_BRIDGE_TARGET = "../../publickey"
# bridge -> (exact indexed target, setup-managed runtime target).  ufm-setup-upgrade reads the same two
# inputs from its own directory (owner principle 1, 2026-10-22), through the same kind of bridge.
SETUP_RUNTIME_BRIDGES = {
    SETUP_RUNTIME_BRIDGE: (SETUP_RUNTIME_BRIDGE_TARGET, "infiniband/01-global.yaml"),
    SETUP_PUBLICKEY_BRIDGE: (SETUP_PUBLICKEY_BRIDGE_TARGET, "infiniband/publickey"),
    "infiniband/bringup/ufm-setup-upgrade/01-global.yaml": ("../../01-global.yaml", "infiniband/01-global.yaml"),
    "infiniband/bringup/ufm-setup-upgrade/publickey": ("../../publickey", "infiniband/publickey"),
}
# A public-key bridge never takes another target, not even one that would otherwise be publishable.
SETUP_PUBLICKEY_BRIDGES = frozenset(name for name, (target, _runtime) in SETUP_RUNTIME_BRIDGES.items()
                                    if target == SETUP_PUBLICKEY_BRIDGE_TARGET)

# Q-170: six text seeds retain the ordinary text scanner. Only the exact
# synthetic workbook may pass the binary check.
P2P_LOG_NAMES = ("01-inventory.log", "02-port-mapping.log", "03-splitter.log")
P2P_TEXT_NAMES = P2P_LOG_NAMES + ("air-template-no-oob.json", "air-template.json", "lldpq-template.dot")
P2P_SEED_ROOT = "DAY0-Prepare/template/p2p-rules/"
P2P_WORKBOOK = P2P_SEED_ROOT + "cvt-template.xlsx"
INTRA_RACK_TEMPLATE_WORKBOOK = "DAY0-Prepare/template/intra-rack.xlsx"
P2P_SEEDS = frozenset(P2P_SEED_ROOT + name for name in P2P_TEXT_NAMES) | {P2P_WORKBOOK}
P2P_BRIDGES = {
    f"ztp/config/{platform}/template/P2P/{name}": f"../../../../../DAY0-Prepare/activate-project/p2p-rules/{name}"
    for platform, names in (("cumulus", P2P_TEXT_NAMES), ("nvos", P2P_LOG_NAMES))
    for name in names
}

PUBLIC_DAY0_TEMPLATE_FILES = frozenset(
    {
        *P2P_SEEDS,
        "DAY0-Prepare/template/.management-pubkeys",
        "DAY0-Prepare/template/01-global.yaml",
        "DAY0-Prepare/template/02-devices_config.csv",
        "DAY0-Prepare/template/02-dhcp-subnet_config.csv",
        # R-016 §10.2 (decision E, owner 2026-11-04; v3.1.1 WP-12): the default ib.csv -> 02-devices_config.csv.
        "DAY0-Prepare/template/ib.csv",
        "DAY0-Prepare/template/README.txt",
        INTRA_RACK_TEMPLATE_WORKBOOK,
        *ZERO_BYTE_PLACEHOLDERS,
        *EMPTY_DIRECTORY_SENTINELS,
    }
)

PUBLIC_LOG_RULES = frozenset(
    {
        *(P2P_SEED_ROOT + name for name in P2P_LOG_NAMES),
        "ztp/config/cumulus/template/P2P/01-inventory.log",
        "ztp/config/cumulus/template/P2P/02-port-mapping.log",
        "ztp/config/cumulus/template/P2P/03-splitter.log",
        "ztp/config/nvos/template/P2P/01-inventory.log",
        "ztp/config/nvos/template/P2P/02-port-mapping.log",
        "ztp/config/nvos/template/P2P/03-splitter.log",
    }
)

FORBIDDEN_ROOTS = frozenset(
    {
        ".agents",
        ".codex",
        "Finished-projects",
        "download",
        "firmware",
        "image",
        "outputs",
        "package-imports",
    }
)

FORBIDDEN_EXACT_PATHS = frozenset(
    {
        "README.md",
        "USER_MANUAL.md",
        "DAY0-Prepare/README.md",
        "ethernet/eth.csv",
        "ethernet/p2p.xlsx",
        "infiniband/ib.csv",
        "infiniband/p2p.xlsx",
        "infra/01-global.yaml",
        "infra/02-devices_config.csv",
        "infra/README.md",
        "monitor/01-global.yaml",
        "monitor/02-devices_config.csv",
        "monitor/monitor.html",
        "monitor/README.md",
        "nvlink/nvsw.csv",
        "nvlink/p2p.xlsx",
        "tools/README.md",
        "tools/ibdiagnet-analyze-tool/README.md",
        "tools/lldp-analyze-tool/README.md",
        "ztp/README.md",
        "ztp/.setup_manifest",
        "ztp/config/cumulus/template/README.md",
        "ztp/config/cumulus/template/P2P/README.md",
        "ztp/config/isc-dhcp-server/README.md",
        "ztp/config/nvos/template/P2P/README.md",
        "ztp/optimize/issue-tracker/README.md",
        "ztp/status",
        "ztp/ztp-bootstrap_oob.sh",
        "ztp/ztp-bootstrap_oobofoob.sh",
        "ztp/ztp.json",
    }
)

FORBIDDEN_BASENAMES = frozenset(
    {
        ".deployment.lock",
        ".sync-code-in-progress",
        "current-release.json",
        "dhcp-release-manifest.json",
        "dhcpd.conf",
        "dhcpd_eth.hosts",
        "dhcpd_ib.hosts",
        "dhcpd_nvl.hosts",
        "p2p-air.json",
    }
)

FORBIDDEN_ARTIFACT_SUFFIXES = frozenset(
    {
        ".7z",
        ".bin",
        ".bz2",
        ".cab",
        ".deb",
        ".doc",
        ".docx",
        ".gz",
        ".img",
        ".jpeg",
        ".jpg",
        ".iso",
        ".jks",
        ".key",
        ".keystore",
        ".p12",
        ".pdf",
        ".pem",
        ".pfx",
        ".ppt",
        ".pptx",
        ".png",
        ".qcow",
        ".qcow2",
        ".rar",
        ".rpm",
        ".tar",
        ".tgz",
        ".vmdk",
        ".vme",
        ".webp",
        ".xls",
        ".xlsm",
        ".xlsx",
        ".xz",
        ".zip",
    }
)

CREDENTIAL_SUFFIXES = frozenset(
    {".key", ".keystore", ".p12", ".pem", ".pfx", ".pub"}
)

# A real redaction regression embeds this marker as input data.  The exception
# is deliberately bound to detector, path, exact line range and whole-block
# digest; moving it or changing either marker/payload makes the audit fail.
EXACT_TEST_FIXTURE_EXCEPTIONS = frozenset(
    {
        (
            "private-key",
            "test_cases/test_diagnostic_bundle.py",
            77,
            79,
            "439e9f9266d149ab9c58be0b9f2a08bcf4f28fc5a861b11b307d00ef1f191f83",
        )
    }
)

# Owner-authorized public bootstrap verifier authority (Q-V2-08).  These are
# deliberately public bcrypt verifiers for two already-public first-install
# passwords; they never attest that an installation is secure.  The audit
# contains only complete-source-line digests, not another copy of either
# verifier.  Every other password hash, including live/rotated state, remains
# prohibited.  Exactly two line authorities is a fail-closed invariant.
PUBLIC_FACTORY_VERIFIER_PATH = "tools/control_auth.py"
PUBLIC_FACTORY_VERIFIER_LINE_AUTHORITIES = (
    (37, "912b19701372081b418f767f4d57634b05e8ec90456488ada12b89222ce17348"),
    (38, "a0ce3c8e88dc89e33c006f97a523eb4cc9b1aa0676e971610f6b64a8110b78d5"),
)
PUBLIC_FACTORY_VERIFIER_CONTEXT_START = 36
PUBLIC_FACTORY_VERIFIER_CONTEXT_END = 39
PUBLIC_FACTORY_VERIFIER_CONTEXT_DIGEST = (
    "6e3347ef4641edd92563455de95ddc0a5e49cd22a28f24108042dbd74022f841"
)

PRIVATE_KEY_RE = re.compile(
    rb"-----BEGIN[ \t]+(?:(?:RSA|DSA|EC|OPENSSH|ENCRYPTED)[ \t]+)?PRIVATE[ \t]+KEY-----"
)

PASSWORD_HASH_RES = (
    re.compile(rb"(?<![./A-Za-z0-9])\$1\$[./A-Za-z0-9]{1,8}\$[./A-Za-z0-9]{22}(?![./A-Za-z0-9])"),
    re.compile(rb"(?<![./A-Za-z0-9])\$5\$[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{43}(?![./A-Za-z0-9])"),
    re.compile(rb"(?<![./A-Za-z0-9])\$6\$[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{86}(?![./A-Za-z0-9])"),
    re.compile(rb"(?<![./A-Za-z0-9])\$2[abxy]\$[0-9]{2}\$[./A-Za-z0-9]{53}(?![./A-Za-z0-9])"),
    re.compile(rb"(?<![./A-Za-z0-9])\$y\$[./A-Za-z0-9]+\$[./A-Za-z0-9]{1,86}\$[./A-Za-z0-9]{20,}(?![./A-Za-z0-9])"),
    re.compile(
        rb"(?<![./A-Za-z0-9])\$[156]\$rounds=[0-9]{4,9}\$"
        rb"[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{20,}(?![./A-Za-z0-9])"
    ),
)

TOKEN_RES = (
    re.compile(rb"(?<![A-Za-z0-9])gh[pousr]_[A-Za-z0-9]{36,255}(?![A-Za-z0-9])"),
    re.compile(rb"(?<![A-Za-z0-9_])github_pat_[A-Za-z0-9_]{82,255}(?![A-Za-z0-9_])"),
    re.compile(rb"(?<![A-Z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])"),
    re.compile(rb"(?<![A-Za-z0-9])xox[baprs]-[A-Za-z0-9-]{20,}(?![A-Za-z0-9-])"),
    re.compile(rb"(?<![A-Za-z0-9])(?:sk|rk)_live_[A-Za-z0-9]{20,}(?![A-Za-z0-9])"),
    re.compile(rb"(?<![A-Za-z0-9])glpat-[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])"),
    re.compile(rb"(?i)(?<![A-Za-z0-9])bearer[ \t]+[A-Za-z0-9._~+/-]{20,}(?![A-Za-z0-9._~+/-])"),
)

SSH_PUBLIC_KEY_RE = re.compile(
    rb"(?<![-A-Za-z0-9])"
    rb"(ssh-(?:rsa|ed25519)|ecdsa-sha2-nistp(?:256|384|521)|"
    rb"sk-(?:ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com|"
    rb"ssh-(?:rsa|ed25519)-cert-v01@openssh\.com|"
    rb"ecdsa-sha2-nistp(?:256|384|521)-cert-v01@openssh\.com)"
    rb"[ \t]+([A-Za-z0-9+/]{24,}={0,3})(?=[ \t]|$)"
)

IPV4_RE = re.compile(
    rb"(?<![0-9])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![0-9])"
)

MAC_RE = re.compile(
    rb"(?i)(?<![0-9a-f])(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}(?![0-9a-f])"
)

COMPACT_MAC_RE = re.compile(
    rb"(?i)(?<![0-9a-f])[0-9a-f]{12}(?![0-9a-f])"
)

CLEARTEXT_CREDENTIAL_RE = re.compile(
    rb"(?i)(?<![A-Za-z0-9_-])[\"']?"
    rb"(?:password|passwd|secret|api[_-]?key|access[_-]?token)[\"']?"
    rb"[ \t]*(?:=|:)[ \t]*([\"'])([^\"'\r\n]{6,})\1"
)

CLEARTEXT_UNQUOTED_CREDENTIAL_RE = re.compile(
    rb"(?i)(?<![A-Za-z0-9_-])"
    rb"(?:password|passwd|secret|api[_-]?key|access[_-]?token)"
    rb"[ \t]*(?:=|:)[ \t]*"
    rb"([A-Za-z0-9][A-Za-z0-9_.!@#%+/-]{5,})(?=[ \t,}\]]|$)"
)

PATH_CREDENTIAL_RE = re.compile(
    rb"(?i)(?<![A-Za-z0-9_-])"
    rb"(?:password|passwd|secret|api[_-]?key|access[_-]?token)="
    rb"[^/\\]{6,}"
)

# Owner-authorized 2026-10-23: in Python source an unquoted value after
# "password=" / "api_key=" is code, never a literal: a variable or attribute
# (``password=password``, ``api_key=self.api_key``) carries no secret.  It is
# exempt only when the tokenizer places a NAME token exactly at the value, so a
# value inside a string, a comment or embedded config text, a number, and every
# non-Python file are still rejected.  A bare name is code only when it repeats
# the keyword or the file binds it (assignment, parameter, import, ...); a lone
# unbound name such as ``api_key=CorrectHorseBattery9`` is still a literal.
PYTHON_SOURCE_SUFFIXES = (".py", ".py.txt")
PYTHON_NAME_CHAIN_RE = re.compile(
    rb"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*"
)

DOCUMENTATION_SUFFIXES = frozenset({".md", ".rst"})
SAFE_CREDENTIAL_LITERALS = frozenset(
    {
        b"******",
        b"example",
        b"placeholder",
        b"redacted",
        b"secret-value",
        b"sentinel",
    }
)

SYNTHETIC_MAC_LITERAL_EXCEPTIONS = {
    "ztp/optimize/feedback.py": frozenset({b"00:00:5e:00:01:06"}),
}

# Owner 2026-12-17 zero-modification rule (v3.1.22 P1): `ztp/tools/spx_config/`
# is copied byte-for-byte unmodified from `fabricstudio-main.tar.gz`.  Only these
# exact whole-file SHA-256 digests and exact sample-comment/JS line numbers may
# pass `cleartext-credential` / `non-synthetic-mac`; any 1-byte edit or copy fails.
VENDORED_SPX_CONFIG_LINE_EXCEPTIONS: dict[str, tuple[str, frozenset[tuple[str, int]]]] = {
    "ztp/tools/spx_config/site_network/templates/bonding_ports.j2": (
        "e868f453647bcbeec643e722f1998c363ff4ff39e3989a729c79478d821b8f15",
        frozenset({("non-synthetic-mac", 112)}),
    ),
    "ztp/tools/spx_config/site_network/templates/dhcp_server.j2": (
        "350e8d1abbc409549d82be056f2f5b2a492a690d87e29017efa3a5ffdd9e67bb",
        frozenset({("non-synthetic-mac", 8), ("non-synthetic-mac", 20), ("non-synthetic-mac", 39)}),
    ),
    "ztp/tools/spx_config/site_network/templates/mlag.j2": (
        "90af96b75b064fa71b73729aabe38c71f4e5d3e8ee83ddec00b1379825300e37",
        frozenset({("non-synthetic-mac", 17)}),
    ),
    "ztp/tools/spx_config/site_network/templates/radius.j2": (
        "d4ba1066951ed33f5199c167525bd1c293973eb6707723f42fae942c4c05e0a9",
        frozenset({
            ("cleartext-credential", 12), ("cleartext-credential", 17),
            ("cleartext-credential", 33), ("cleartext-credential", 38),
        }),
    ),
    "ztp/tools/spx_config/site_network/templates/svi_ports.j2": (
        "6f62f8a0f9a574df4b059578fc94552b7051f7aeedf8b2b087186d8b91fc44bf",
        frozenset({
            ("non-synthetic-mac", 14), ("non-synthetic-mac", 40),
            ("non-synthetic-mac", 67), ("non-synthetic-mac", 100),
            ("non-synthetic-mac", 113),
        }),
    ),
    "ztp/tools/spx_config/site_network/templates/swp_ports.j2": (
        "5308e846abe6dcb2f18241e8b7583d0e8e670f9bd04546631d76b9c295b8f687",
        frozenset({("non-synthetic-mac", 171)}),
    ),
    "ztp/tools/spx_config/site_network/templates/tacacs.j2": (
        "e5bf097c81fb3eb8dd199d825e450350d4762ec030ead20f02e2059979bac404",
        frozenset({
            ("cleartext-credential", 12), ("cleartext-credential", 17),
            ("cleartext-credential", 33), ("cleartext-credential", 38),
        }),
    ),
    "ztp/tools/spx_config/site_network/templates/vtep_anycast_mac.j2": (
        "5af82b41add1cebd583e94ff037565e019601d664d6148cbaf1c1d7cc7b4b079",
        frozenset({
            ("non-synthetic-mac", 7), ("non-synthetic-mac", 13), ("non-synthetic-mac", 17),
        }),
    ),
    "ztp/tools/spx_config/web/account.js": (
        "a5519ab737461fb211f04f57e65fb33739fa0637f63210c436c6660d5dd93b6f",
        frozenset({("cleartext-credential", 124), ("cleartext-credential", 144)}),
    ),
    "ztp/tools/spx_config/web/g6.min.js": (
        "3e091a94fd08994a383ff34bfba256bb8e382e4be4042197a206d2ecc0957331",
        frozenset({("non-synthetic-mac", 60)}),
    ),
}

VRR_MAC_FIELD_RE = re.compile(
    rb"(?i)(?:base[_-]?mac|vrr[_-]?mac|mac-address|hwaddress)"
)
VRR_MAC_BASE = int("00005e000000", 16)
VRR_MAC_MAX = VRR_MAC_BASE + 4094


@dataclass(frozen=True)
class Finding:
    kind: str
    path: str
    message: str
    line: int | None = None


@dataclass(frozen=True)
class IndexEntry:
    mode: str
    object_id: str


class AuditError(RuntimeError):
    """The audit could not establish a trustworthy candidate set."""


def _validate_factory_verifier_authority() -> dict[int, str]:
    authorities = PUBLIC_FACTORY_VERIFIER_LINE_AUTHORITIES
    if len(authorities) != 2:
        raise AuditError(
            "public factory verifier authority must contain exactly two line digests"
        )
    line_map = dict(authorities)
    if len(line_map) != 2 or tuple(sorted(line_map)) != (37, 38):
        raise AuditError(
            "public factory verifier authority must bind exactly lines 37 and 38"
        )
    if any(re.fullmatch(r"[0-9a-f]{64}", digest) is None for digest in line_map.values()):
        raise AuditError("public factory verifier line digest is malformed")
    if len(set(line_map.values())) != 2:
        raise AuditError("public factory verifier line digests must be distinct")
    if re.fullmatch(r"[0-9a-f]{64}", PUBLIC_FACTORY_VERIFIER_CONTEXT_DIGEST) is None:
        raise AuditError("public factory verifier context digest is malformed")
    if (
        PUBLIC_FACTORY_VERIFIER_CONTEXT_START,
        PUBLIC_FACTORY_VERIFIER_CONTEXT_END,
    ) != (36, 39):
        raise AuditError("public factory verifier context range changed")
    return line_map


def git_candidates(root: Path) -> list[str]:
    command = [
        "git",
        "-C",
        os.fspath(root),
        "ls-files",
        "--cached",
        "--others",
        "--exclude-standard",
        "-z",
        "--",
    ]
    try:
        process = subprocess.run(command, check=False, capture_output=True)
    except OSError as exc:
        raise AuditError("Git candidate discovery could not be started") from exc
    if process.returncode != 0:
        raise AuditError("Git candidate discovery failed")
    paths = [os.fsdecode(raw) for raw in process.stdout.split(b"\0") if raw]
    if len(paths) != len(set(paths)):
        raise AuditError("Git returned duplicate candidate paths")
    return sorted(paths)


def git_deleted_paths(root: Path) -> set[str]:
    command = ["git", "-C", os.fspath(root), "ls-files", "--deleted", "-z", "--"]
    try:
        process = subprocess.run(command, check=False, capture_output=True)
    except OSError as exc:
        raise AuditError("Git deleted-path discovery could not be started") from exc
    if process.returncode != 0:
        raise AuditError("Git deleted-path discovery failed")
    return {os.fsdecode(raw) for raw in process.stdout.split(b"\0") if raw}


def git_head_entries(root: Path) -> dict[str, IndexEntry]:
    verify = subprocess.run(
        ["git", "-C", os.fspath(root), "rev-parse", "--verify", "-q", "HEAD^{tree}"],
        check=False,
        capture_output=True,
    )
    if verify.returncode != 0:
        return {}
    process = subprocess.run(
        ["git", "-C", os.fspath(root), "ls-tree", "-r", "-z", "HEAD"],
        check=False,
        capture_output=True,
    )
    if process.returncode != 0:
        raise AuditError("Git HEAD tree discovery failed")
    entries: dict[str, IndexEntry] = {}
    for raw in process.stdout.split(b"\0"):
        if not raw:
            continue
        try:
            metadata, encoded_path = raw.split(b"\t", 1)
            mode, _obj_type, object_id = metadata.split(b" ", 2)
            relative = os.fsdecode(encoded_path)
        except ValueError as exc:
            raise AuditError("Git returned an invalid HEAD tree record") from exc
        entries[relative] = IndexEntry(
            mode.decode("ascii", "strict"),
            object_id.decode("ascii", "strict"),
        )
    return entries


def git_index_entries(root: Path) -> dict[str, IndexEntry]:
    command = ["git", "-C", os.fspath(root), "ls-files", "--stage", "-z", "--"]
    try:
        process = subprocess.run(command, check=False, capture_output=True)
    except OSError as exc:
        raise AuditError("Git index discovery could not be started") from exc
    if process.returncode != 0:
        raise AuditError("Git index discovery failed")
    entries: dict[str, IndexEntry] = {}
    for raw in process.stdout.split(b"\0"):
        if not raw:
            continue
        try:
            metadata, encoded_path = raw.split(b"\t", 1)
            mode, object_id, stage = metadata.split(b" ", 2)
            relative = os.fsdecode(encoded_path)
        except ValueError as exc:
            raise AuditError("Git returned an invalid index record") from exc
        if stage != b"0":
            raise AuditError("Git index contains unresolved merge entries")
        decoded_mode = mode.decode("ascii", "strict")
        decoded_id = object_id.decode("ascii", "strict")
        if not re.fullmatch(r"[0-9a-f]{40,64}", decoded_id):
            raise AuditError("Git returned an invalid object identifier")
        if relative in entries:
            raise AuditError("Git returned duplicate index entries")
        entries[relative] = IndexEntry(decoded_mode, decoded_id)
    return entries


def git_index_blob(root: Path, entry: IndexEntry) -> tuple[int, bytes | None]:
    size_process = subprocess.run(
        ["git", "-C", os.fspath(root), "cat-file", "-s", entry.object_id],
        check=False,
        capture_output=True,
        text=True,
    )
    if size_process.returncode != 0:
        raise AuditError("Git index object size could not be read")
    try:
        size = int(size_process.stdout.strip())
    except ValueError as exc:
        raise AuditError("Git returned an invalid index object size") from exc
    if size < 0:
        raise AuditError("Git returned a negative index object size")
    if size > MAX_BLOB_BYTES:
        return size, None
    blob_process = subprocess.run(
        ["git", "-C", os.fspath(root), "cat-file", "blob", entry.object_id],
        check=False,
        capture_output=True,
    )
    if blob_process.returncode != 0 or len(blob_process.stdout) != size:
        raise AuditError("Git index object could not be read exactly")
    return size, blob_process.stdout


def validate_relative_path(raw: str) -> PurePosixPath:
    if not raw or "\x00" in raw or "\\" in raw:
        raise AuditError("Git returned an unsafe candidate path")
    path = PurePosixPath(raw)
    if path.is_absolute() or any(part in {"", ".", ".."} for part in path.parts):
        raise AuditError("Git returned a candidate path outside the repository")
    return path


def non_synthetic_mac_matches(data: bytes) -> list[re.Match[bytes]]:
    matches: list[re.Match[bytes]] = []
    for pattern in (MAC_RE, COMPACT_MAC_RE):
        for match in pattern.finditer(data):
            compact = match.group(0).replace(b":", b"").replace(b"-", b"")
            if int(compact, 16) == 0:
                # The all-zero value is a non-routable negative-test sentinel,
                # never a copied device identity.
                continue
            first_octet = int(compact[:2], 16)
            # Locally administered unicast addresses are synthetic fixtures.
            # Group addresses are protocol constants rather than identities.
            if not (first_octet & 0x02) and not (first_octet & 0x01):
                matches.append(match)
    return matches


def explicit_vrr_protocol_mac(line: bytes, match: re.Match[bytes]) -> bool:
    """Allow only the configured VRR base and its VLAN-derived address space.

    The 00:00:5e values are protocol configuration, not device identities.  A
    value from the same range under an arbitrary identity field remains
    rejected, so this exception cannot mask a copied switch MAC.
    """
    if not VRR_MAC_FIELD_RE.search(line):
        return False
    compact = match.group(0).lower().replace(b":", b"").replace(b"-", b"")
    try:
        value = int(compact, 16)
    except ValueError:
        return False
    return VRR_MAC_BASE <= value <= VRR_MAC_MAX


def sensitive_path_finding(relative: str) -> Finding | None:
    encoded = os.fsencode(relative)
    basename = PurePosixPath(relative).name
    if (
        basename == ".env"
        or basename.startswith(".env.")
        or basename.startswith("id_rsa")
        or basename.startswith("id_ed25519")
        or non_synthetic_mac_matches(encoded)
        or any(pattern.search(encoded) for pattern in PASSWORD_HASH_RES)
        or any(pattern.search(encoded) for pattern in TOKEN_RES)
        or PATH_CREDENTIAL_RE.search(encoded)
    ):
        return Finding(
            "sensitive-path",
            relative,
            "candidate path contains a private identity or credential marker",
        )
    return None


def field_path_finding(relative: str) -> Finding | None:
    if relative in PUBLIC_RUNTIME_SKELETON_READMES:
        return None
    path = PurePosixPath(relative)
    parts = path.parts
    if parts[0] in FORBIDDEN_ROOTS or parts[0].startswith(".codex_tmp"):
        return Finding("field-path", relative, "local/runtime root is not publishable")
    if parts[0] == "apps":
        return Finding("field-path", relative, "offline package content is not publishable")
    if parts[0] == "DAY0-Prepare" and len(parts) >= 3:
        if parts[1] != "template":
            return Finding("field-path", relative, "real DAY0 project directories are private")
        if relative not in PUBLIC_DAY0_TEMPLATE_FILES:
            return Finding("field-path", relative, "unexpected DAY0 template artifact")
    if relative in FORBIDDEN_EXACT_PATHS or path.name in FORBIDDEN_BASENAMES:
        return Finding("field-path", relative, "generated/runtime file is not publishable")
    if (
        len(parts) == 5
        and parts[:3] == ("ztp", "optimize", "issue-tracker")
        and parts[3].startswith("OPT-")
        and parts[4] == "README.md"
    ):
        return Finding("field-path", relative, "internal incident documentation is private")
    if any(part in {"collected", "dumps", "logs"} for part in parts):
        if relative not in EMPTY_DIRECTORY_SENTINELS:
            return Finding("field-path", relative, "runtime evidence directory is private")
    if any(part.startswith("99-output") for part in parts):
        if relative not in EMPTY_DIRECTORY_SENTINELS:
            return Finding("field-path", relative, "generated output is not publishable")
    if path.suffix.lower() == ".log" and relative not in PUBLIC_LOG_RULES:
        return Finding("field-path", relative, "runtime log is not publishable")
    return None


def valid_ssh_public_key(algorithm: bytes, encoded: bytes) -> bool:
    try:
        padding = b"=" * (-len(encoded) % 4)
        blob = base64.b64decode(encoded + padding, validate=True)
        if len(blob) < 8:
            return False
        (length,) = struct.unpack(">I", blob[:4])
        if length <= 0 or length > len(blob) - 4:
            return False
        return blob[4 : 4 + length] == algorithm
    except (ValueError, struct.error):
        return False


def exception_allowed(
    kind: str,
    relative: str,
    line_number: int,
    lines_with_endings: Sequence[bytes],
) -> bool:
    for detector, path, start, end, expected_digest in EXACT_TEST_FIXTURE_EXCEPTIONS:
        if (kind, relative, line_number) != (detector, path, start):
            continue
        block = b"".join(lines_with_endings[start - 1 : end])
        if hashlib.sha256(block).hexdigest() == expected_digest:
            return True
    return False


def public_factory_verifier_allowed(
    relative: str,
    line_number: int,
    lines_with_endings: Sequence[bytes],
) -> tuple[bool, bool]:
    """Return ``(allowed, known_factory_position)`` for one hash line.

    Acceptance requires the exact path, exact two line positions, exact
    complete-line bytes, exact surrounding factory block and exactly two hash
    matches in the whole file.  A mismatch at the known position remains a
    rejection, but receives the actionable factory-line diagnostic required by
    Q-V2-08 instead of being confused with an unrelated leaked verifier.
    """
    line_authorities = _validate_factory_verifier_authority()
    known_position = (
        relative == PUBLIC_FACTORY_VERIFIER_PATH
        and line_number in line_authorities
    )
    if not known_position:
        return False, False

    if not _public_factory_verifier_file_exact(lines_with_endings):
        return False, True
    return True, True


def _public_factory_verifier_file_exact(
    lines_with_endings: Sequence[bytes],
) -> bool:
    line_authorities = _validate_factory_verifier_authority()
    hash_positions: list[int] = []
    for current_line_number, raw_line in enumerate(lines_with_endings, 1):
        line = raw_line.rstrip(b"\r\n")
        for pattern in PASSWORD_HASH_RES:
            hash_positions.extend(
                current_line_number for _match in pattern.finditer(line)
            )
    if sorted(hash_positions) != [37, 38]:
        return False
    if len(lines_with_endings) < PUBLIC_FACTORY_VERIFIER_CONTEXT_END:
        return False
    for line_number, expected_digest in line_authorities.items():
        raw_line = lines_with_endings[line_number - 1]
        if hashlib.sha256(raw_line).hexdigest() != expected_digest:
            return False
    context = b"".join(
        lines_with_endings[
            PUBLIC_FACTORY_VERIFIER_CONTEXT_START - 1 :
            PUBLIC_FACTORY_VERIFIER_CONTEXT_END
        ]
    )
    if hashlib.sha256(context).hexdigest() != PUBLIC_FACTORY_VERIFIER_CONTEXT_DIGEST:
        return False
    return True


@dataclass(frozen=True)
class PythonNames:
    positions: frozenset   # (line, character column) of every NAME token
    bound: frozenset       # names the file binds


def python_bound_names(data: bytes) -> frozenset:
    """Names the source binds: assignment, loop and comprehension targets,
    parameters, imports, definitions, with/except aliases, global/nonlocal.
    Empty when it does not parse (then only keyword repeats and attributes
    are exempt)."""
    try:
        tree = ast.parse(data)
    except (SyntaxError, ValueError):
        return frozenset()
    bound = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            bound.add(node.id)
        elif isinstance(node, ast.arg):
            bound.add(node.arg)
        elif isinstance(node, ast.alias):
            bound.add((node.asname or node.name).split(".")[0])
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            bound.add(node.name)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            bound.add(node.name)
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            bound.update(node.names)
    return frozenset(bound)


def python_name_positions(relative: str, data: bytes) -> PythonNames | None:
    """The NAME token positions and bound names of Python source, or None when
    the path is not Python source or does not tokenize (then nothing is
    exempt)."""
    if not relative.lower().endswith(PYTHON_SOURCE_SUFFIXES):
        return None
    try:
        positions = frozenset(
            token.start
            for token in tokenize.tokenize(io.BytesIO(data).readline)
            if token.type == tokenize.NAME
        )
    except (tokenize.TokenError, SyntaxError, UnicodeDecodeError, LookupError):
        return None
    return PythonNames(positions, python_bound_names(data))


def unquoted_value_is_python_name(
    line: bytes, match: re.Match, line_number: int, names: PythonNames | None,
) -> bool:
    value = match.group(1)
    if names is None or not PYTHON_NAME_CHAIN_RE.fullmatch(value):
        return False
    column = len(line[: match.start(1)].decode("utf-8", errors="replace"))
    if (line_number, column) not in names.positions:
        return False
    parts = value.decode("ascii").split(".")
    if len(parts) > 1:
        return True                       # attribute access: self.api_key
    keyword = re.match(
        rb"(?i)[A-Za-z_-]+", line[match.start(0): match.start(1)]
    ).group(0).decode("ascii")
    return parts[0].casefold() == keyword.casefold() or parts[0] in names.bound


def scan_content(relative: str, data: bytes) -> list[Finding]:
    _validate_factory_verifier_authority()
    python_names = python_name_positions(relative, data)
    vendored_pin = VENDORED_SPX_CONFIG_LINE_EXCEPTIONS.get(relative)
    vendored_allowed_lines: frozenset[tuple[str, int]] = (
        vendored_pin[1]
        if vendored_pin is not None and hashlib.sha256(data).hexdigest() == vendored_pin[0]
        else frozenset()
    )
    findings: list[Finding] = []
    lines_with_endings = data.splitlines(keepends=True)
    factory_file_changed = (
        relative == PUBLIC_FACTORY_VERIFIER_PATH
        and not _public_factory_verifier_file_exact(lines_with_endings)
    )
    factory_change_message = (
        "known factory record line changed; if this change was intentional, "
        "update the allowlist digest AND re-run the semantic factory tests"
    )
    if factory_file_changed:
        findings.append(
            Finding(
                "password-hash",
                relative,
                factory_change_message,
                PUBLIC_FACTORY_VERIFIER_CONTEXT_START,
            )
        )
    for line_number, raw_line in enumerate(lines_with_endings, 1):
        line = raw_line.rstrip(b"\r\n")
        if PRIVATE_KEY_RE.search(line):
            if not exception_allowed(
                "private-key", relative, line_number, lines_with_endings
            ):
                findings.append(
                    Finding("private-key", relative, "private-key material is not public", line_number)
                )
        if any(pattern.search(line) for pattern in PASSWORD_HASH_RES):
            allowed, known_factory_position = public_factory_verifier_allowed(
                relative, line_number, lines_with_endings
            )
            if not allowed:
                if known_factory_position:
                    if factory_file_changed:
                        continue
                    message = factory_change_message
                else:
                    message = "unknown reusable password hash is not public"
                findings.append(
                    Finding("password-hash", relative, message, line_number)
                )
        if any(pattern.search(line) for pattern in TOKEN_RES):
            findings.append(Finding("token", relative, "access token is not public", line_number))
        credential = CLEARTEXT_CREDENTIAL_RE.search(line)
        unquoted_credential = next(
            (
                match for match in CLEARTEXT_UNQUOTED_CREDENTIAL_RE.finditer(line)
                if not unquoted_value_is_python_name(
                    line, match, line_number, python_names,
                )
            ),
            None,
        )
        if credential is not None or unquoted_credential is not None:
            value = (
                credential.group(2)
                if credential is not None
                else unquoted_credential.group(1)
            ).strip().lower()
            if (
                value not in SAFE_CREDENTIAL_LITERALS
                and b"{{" not in value
                and b"${" not in value
                and not value.startswith(b"$")
                and ("cleartext-credential", line_number) not in vendored_allowed_lines
            ):
                findings.append(
                    Finding(
                        "cleartext-credential",
                        relative,
                        "literal credential value is not public",
                        line_number,
                    )
                )
        if (
            PurePosixPath(relative).suffix.lower() not in DOCUMENTATION_SUFFIXES
            and relative != "test_cases/audit_public_tree.py"
            and ("non-synthetic-mac", line_number) not in vendored_allowed_lines
        ):
            mac_matches = [
                match
                for match in non_synthetic_mac_matches(line)
                if (
                    match.group(0).lower()
                    not in SYNTHETIC_MAC_LITERAL_EXCEPTIONS.get(relative, frozenset())
                    and not explicit_vrr_protocol_mac(line, match)
                )
            ]
            if mac_matches:
                findings.append(
                    Finding(
                        "non-synthetic-mac",
                        relative,
                        "globally administered device MAC is not allowed in public source/test text",
                        line_number,
                    )
                )
        for match in SSH_PUBLIC_KEY_RE.finditer(line):
            if valid_ssh_public_key(match.group(1), match.group(2)):
                findings.append(
                    Finding("ssh-public-key", relative, "SSH public keys identify operators", line_number)
                )
                break
    return findings


def inspect_regular_data(relative: str, data: bytes) -> list[Finding]:
    findings: list[Finding] = []
    suffix = PurePosixPath(relative).suffix.lower()
    if suffix in CREDENTIAL_SUFFIXES:
        if relative not in ZERO_BYTE_PLACEHOLDERS or data:
            findings.append(Finding("credential-file", relative, "credential/key files are not public"))
            return findings
    if relative == P2P_WORKBOOK:
        if len(data) == 7105 and hashlib.sha256(data).hexdigest() == (
            "80e4d1260c24fd33dae6b4cefaf92ac0db5462a30202bc4126ca43aff1a3ba87"
        ):
            return findings
        return [Finding("binary-artifact", relative, "synthetic P2P workbook changed")]
    if relative == INTRA_RACK_TEMPLATE_WORKBOOK:
        if len(data) == 17491 and hashlib.sha256(data).hexdigest() == (
            "3839b6c36cbcb8e3eaf33979404f584994288e02c0331ffe52640b55eef7f500"
        ):
            return findings
        return [Finding("binary-artifact", relative, "synthetic intra-rack template workbook changed")]
    if suffix in FORBIDDEN_ARTIFACT_SUFFIXES:
        if relative not in ZERO_BYTE_PLACEHOLDERS or data:
            findings.append(Finding("binary-artifact", relative, "binary/package artifact is not public"))
            return findings
    if relative in ZERO_BYTE_PLACEHOLDERS and data:
        findings.append(Finding("placeholder-content", relative, "canonical placeholder must remain empty"))
        return findings
    if relative in EMPTY_DIRECTORY_SENTINELS and data != EMPTY_DIRECTORY_SENTINEL_CONTENT:
        findings.append(Finding("placeholder-content", relative, "directory sentinel content changed"))
        return findings
    if b"\0" in data:
        findings.append(
            Finding("binary-content", relative, "unknown binary content is not publishable")
        )
        return findings
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        findings.append(
            Finding("binary-content", relative, "non-UTF-8 content is not publishable")
        )
        return findings
    if (
        relative == "DAY0-Prepare/template/.management-pubkeys"
        and data != b"mgmt-server.pub\n"
    ):
        findings.append(
            Finding(
                "placeholder-content",
                relative,
                "management key manifest changed from public placeholder",
            )
        )
        return findings
    findings.extend(scan_content(relative, data))
    return findings


def target_is_candidate(root: Path, resolved: Path, candidates: set[str]) -> bool:
    try:
        relative = resolved.relative_to(root).as_posix()
    except ValueError:
        return False
    if resolved.is_dir():
        prefix = relative.rstrip("/") + "/"
        return any(candidate.startswith(prefix) for candidate in candidates)
    return relative in candidates


def index_symlink_target_is_candidate(
    relative: str, target: str, candidates: set[str]
) -> tuple[bool, str | None]:
    if not target or "\x00" in target or os.path.isabs(target):
        return False, "absolute-symlink"
    parent = PurePosixPath(relative).parent.as_posix()
    combined = posixpath.normpath(posixpath.join(parent, target))
    if combined == ".." or combined.startswith("../") or combined.startswith("/"):
        return False, "escaping-symlink"
    if combined in candidates:
        return True, None
    prefix = combined.rstrip("/") + "/"
    if any(candidate.startswith(prefix) for candidate in candidates):
        return True, None
    return False, "unpublished-symlink"


def exact_setup_runtime_bridge(
    root: Path, relative: str, target: str, entry: IndexEntry | None,
) -> bool:
    bridge = SETUP_RUNTIME_BRIDGES.get(relative)
    if bridge is None or target != bridge[0] or entry is None or entry.mode != "120000":
        return False
    # The setup-managed target may be absent in a source checkout.  A present
    # target (including a dangling symlink) must take the ordinary publication
    # and containment checks; Path.exists() would hide dangling symlinks.
    runtime_target = root / bridge[1]
    try:
        runtime_target.lstat()
    except FileNotFoundError:
        return True
    except OSError as exc:
        raise AuditError("setup runtime bridge target cannot be inspected") from exc
    return False


def inspect_p2p_bridge(
    root: Path, relative: str, entry: IndexEntry | None, target: str,
) -> list[Finding]:
    if entry is None or entry.mode != "120000" or target != P2P_BRIDGES[relative]:
        return [Finding("invalid-runtime-bridge", relative, "expected the exact indexed P2P link")]
    # A runtime project is not a source input. Check the pointer itself,
    # never resolve it into a project or treat a missing rule as no project.
    try:
        (root / "DAY0-Prepare/activate-project").lstat()
    except FileNotFoundError:
        return []
    except OSError as exc:
        raise AuditError("P2P project pointer cannot be inspected") from exc
    return [Finding("unpublished-symlink", relative, "active project is not a public source target")]


def inspect_index_candidate(
    root: Path,
    relative: str,
    entry: IndexEntry,
    candidates: set[str],
) -> list[Finding]:
    try:
        validate_relative_path(relative)
    except AuditError:
        return [Finding("unsafe-path", "<redacted>", "unsafe Git path")]
    size, data = git_index_blob(root, entry)
    if size > MAX_BLOB_BYTES:
        return [Finding("large-blob", relative, "indexed blob exceeds the 5 MiB public limit")]
    assert data is not None
    if relative in P2P_SEEDS and entry.mode not in {"100644", "100755"}:
        return [Finding("special-file", relative, "P2P seed must be an indexed regular file")]
    if relative in P2P_BRIDGES:
        return inspect_p2p_bridge(root, relative, entry, os.fsdecode(data))
    if relative in SETUP_RUNTIME_BRIDGES and entry.mode != "120000":
        return [Finding("invalid-runtime-bridge", relative, "setup bridge must be an indexed symlink")]
    if entry.mode == "120000":
        target = os.fsdecode(data)
        if relative in SETUP_PUBLICKEY_BRIDGES and target != SETUP_PUBLICKEY_BRIDGE_TARGET:
            return [Finding("invalid-runtime-bridge", relative, "public-key bridge target changed")]
        if exact_setup_runtime_bridge(root, relative, target, entry):
            return []
        valid, kind = index_symlink_target_is_candidate(relative, target, candidates)
        if valid:
            return []
        messages = {
            "absolute-symlink": "indexed absolute symlink is not portable",
            "escaping-symlink": "indexed symlink escapes repository",
            "unpublished-symlink": "indexed symlink target is excluded from Git publication",
        }
        assert kind is not None
        return [Finding(kind, relative, messages[kind])]
    if entry.mode not in {"100644", "100755"}:
        return [Finding("special-file", relative, "unsupported Git index mode")]
    return inspect_regular_data(relative, data)


def inspect_candidate(
    root: Path, relative: str, candidates: set[str], entry: IndexEntry | None,
) -> list[Finding]:
    findings: list[Finding] = []
    try:
        pure = validate_relative_path(relative)
    except AuditError:
        return [Finding("unsafe-path", "<redacted>", "unsafe Git path")]

    field = field_path_finding(relative)
    if field is not None:
        findings.append(field)
    sensitive_path = sensitive_path_finding(relative)
    if sensitive_path is not None:
        findings.append(sensitive_path)

    path = root.joinpath(*pure.parts)
    try:
        info = path.lstat()
    except OSError:
        findings.append(Finding("missing-candidate", relative, "Git candidate is absent"))
        return findings

    if relative in P2P_SEEDS:
        if entry is None:
            findings.append(Finding("missing-index", relative, "P2P seed must be tracked"))
        if not stat.S_ISREG(info.st_mode):
            findings.append(Finding("special-file", relative, "P2P seed must be a regular file"))
            return findings
    if relative in P2P_BRIDGES and not stat.S_ISLNK(info.st_mode):
        findings.append(Finding("invalid-runtime-bridge", relative, "P2P bridge must be a symlink"))
        return findings
    if relative in SETUP_RUNTIME_BRIDGES and not stat.S_ISLNK(info.st_mode):
        findings.append(Finding("invalid-runtime-bridge", relative, "setup bridge must be a symlink"))
        return findings

    if stat.S_ISLNK(info.st_mode):
        try:
            target = os.readlink(path)
        except OSError:
            findings.append(Finding("broken-symlink", relative, "symlink target cannot be read"))
            return findings
        if relative in P2P_BRIDGES:
            findings.extend(inspect_p2p_bridge(root, relative, entry, target))
            return findings
        if relative in SETUP_PUBLICKEY_BRIDGES and target != SETUP_PUBLICKEY_BRIDGE_TARGET:
            findings.append(Finding("invalid-runtime-bridge", relative, "public-key bridge target changed"))
            return findings
        if exact_setup_runtime_bridge(root, relative, target, entry):
            return findings
        if os.path.isabs(target):
            findings.append(Finding("absolute-symlink", relative, "absolute symlink is not portable"))
            return findings
        lexical = Path(os.path.abspath(os.path.join(os.fspath(path.parent), target)))
        try:
            lexical.relative_to(root)
        except ValueError:
            findings.append(Finding("escaping-symlink", relative, "symlink escapes repository"))
            return findings
        try:
            resolved = path.resolve(strict=True)
        except (OSError, RuntimeError):
            findings.append(Finding("broken-symlink", relative, "symlink target does not exist"))
            return findings
        try:
            resolved.relative_to(root)
        except ValueError:
            findings.append(Finding("escaping-symlink", relative, "symlink resolves outside repository"))
            return findings
        if not target_is_candidate(root, resolved, candidates):
            findings.append(
                Finding("unpublished-symlink", relative, "symlink target is excluded from Git publication")
            )
        return findings

    if not stat.S_ISREG(info.st_mode):
        findings.append(Finding("special-file", relative, "only regular files and symlinks are public"))
        return findings
    if info.st_nlink != 1:
        findings.append(Finding("hardlink", relative, "multiply-linked files are not publishable"))
    if info.st_size > MAX_BLOB_BYTES:
        findings.append(Finding("large-blob", relative, "blob exceeds the 5 MiB public limit"))
        return findings

    try:
        data = path.read_bytes()
    except OSError:
        findings.append(Finding("unreadable-file", relative, "candidate cannot be inspected"))
        return findings
    findings.extend(inspect_regular_data(relative, data))
    return findings


def redact_display_path(path: str) -> str:
    encoded = os.fsencode(path)
    for pattern in TOKEN_RES:
        encoded = pattern.sub(b"<redacted>", encoded)
    for pattern in PASSWORD_HASH_RES:
        encoded = pattern.sub(b"<redacted>", encoded)
    encoded = IPV4_RE.sub(b"<redacted-ipv4>", encoded)
    encoded = MAC_RE.sub(b"<redacted-mac>", encoded)
    encoded = COMPACT_MAC_RE.sub(b"<redacted-mac>", encoded)
    encoded = PATH_CREDENTIAL_RE.sub(b"<redacted-credential>", encoded)
    return json.dumps(os.fsdecode(encoded), ensure_ascii=True)


def audit(root: Path) -> tuple[list[str], list[Finding]]:
    try:
        root = root.resolve(strict=True)
    except OSError as exc:
        raise AuditError("repository root does not exist") from exc
    if not root.is_dir():
        raise AuditError("repository root is not a directory")
    candidates = git_candidates(root)
    index_entries = git_index_entries(root)
    deleted_paths = git_deleted_paths(root)
    if deleted_paths:
        head_entries = git_head_entries(root)
        unstaged_head_deletions = {
            rel
            for rel in deleted_paths
            if rel in index_entries and head_entries.get(rel) == index_entries[rel]
        }
        if unstaged_head_deletions:
            candidates = [rel for rel in candidates if rel not in unstaged_head_deletions]
    candidate_set = set(candidates)
    findings: list[Finding] = []
    for relative in candidates:
        entry = index_entries.get(relative)
        findings.extend(inspect_candidate(root, relative, candidate_set, entry))
        if entry is not None:
            findings.extend(inspect_index_candidate(root, relative, entry, candidate_set))
    return candidates, list(dict.fromkeys(findings))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Audit Git publication candidates for public-boundary violations."
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parents[1],
        help="Git worktree to audit (default: repository containing this script)",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        candidates, findings = audit(args.root)
    except AuditError as exc:
        print(f"[ERROR] Public repository audit could not run: {exc}", file=sys.stderr)
        return 2
    if findings:
        for finding in findings:
            location = redact_display_path(finding.path)
            if finding.line is not None:
                location += f":{finding.line}"
            print(f"[ERROR] {location} [{finding.kind}]: {finding.message}", file=sys.stderr)
        print(
            f"[ERROR] Public repository audit rejected {len(findings)} finding(s); "
            "matched values were not printed.",
            file=sys.stderr,
        )
        return 1
    print(f"[OK] Public repository audit passed: {len(candidates)} Git candidate(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
