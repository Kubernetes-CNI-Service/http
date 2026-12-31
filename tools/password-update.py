#!/usr/bin/env python3
"""Safely rotate Cumulus and NVOS password hashes in a project global YAML."""

from __future__ import annotations

import argparse
import ctypes
from dataclasses import dataclass
import getpass
import hashlib
import hmac
import json
import os
from pathlib import Path
import platform
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
from typing import Iterable
import warnings

import yaml
from yaml.nodes import MappingNode, Node, ScalarNode, SequenceNode

_TOOLS_DIR = str(Path(__file__).resolve().parent)
if _TOOLS_DIR not in sys.path:
    sys.path.insert(0, _TOOLS_DIR)

import cli_args  # noqa: E402
from deployment_lock import DeploymentLockError, deployment_lock  # noqa: E402
from project_contract import (  # noqa: E402
    SWITCH_CONFIG_FAMILIES,
    SWITCH_CREDENTIAL_FAMILY_ORDER,
    SWITCH_CREDENTIAL_PATHS,
)
import project_loader  # noqa: E402
from ztp_service_runtime import RuntimeContractError, stop_native_ztp_monitors  # noqa: E402


ROOT = Path(__file__).resolve().parents[1]
DAY0 = ROOT / "DAY0-Prepare"
GLOBAL_FILENAME = "01-global.yaml"
DEVICES_FILENAME = "02-devices_config.csv"
MAX_GLOBAL_SIZE = 4 * 1024 * 1024
MIN_PASSWORD_LENGTH = 8
MAX_PASSWORD_LENGTH = 128
SECTION_ORDER = SWITCH_CREDENTIAL_FAMILY_ORDER
HASH_METHODS = {
    "spx": ("sha-512", "$6$", "SHA-512 crypt"),
    "eth": ("sha-512", "$6$", "SHA-512 crypt"),
    "ib": ("yescrypt", "$y$", "yescrypt"),
    "nvl": ("yescrypt", "$y$", "yescrypt"),
}
YAML_STRING_TAG = "tag:yaml.org,2002:str"
LIBXCRYPT_RANDOM_SIZE = 32
LIBXCRYPT_SALT_BUFFER_SIZE = 192
LIBXCRYPT_WORKSPACE_SIZE = 128 * 1024
HOMEBREW_LIBXCRYPT_CANDIDATES = (
    (
        Path("/opt/homebrew/opt/libxcrypt/lib/libcrypt.2.dylib"),
        Path("/opt/homebrew/Cellar/libxcrypt"),
    ),
    (
        Path("/usr/local/opt/libxcrypt/lib/libcrypt.2.dylib"),
        Path("/usr/local/Cellar/libxcrypt"),
    ),
)


class PasswordUpdateError(RuntimeError):
    """The requested password rotation is unsafe or cannot be completed."""


@dataclass(frozen=True)
class ScalarTarget:
    """One exact password scalar in the source YAML."""

    section: str
    field: str
    node: ScalarNode


@dataclass(frozen=True)
class FileSnapshot:
    """An immutable read of one validated regular file."""

    data: bytes
    metadata: os.stat_result
    sha256: str


@dataclass(frozen=True)
class UpdateResult:
    """Safe, non-secret evidence for one preview or committed update."""

    path: Path
    sections: tuple[str, ...]
    before_sha256: str
    after_sha256: str
    changed: bool
    dry_run: bool


def _mapping_items(node: Node, label: str) -> dict[str, Node]:
    if not isinstance(node, MappingNode):
        raise PasswordUpdateError(f"{label} 必须是 YAML mapping")
    result: dict[str, Node] = {}
    for key_node, value_node in node.value:
        if not isinstance(key_node, ScalarNode) or key_node.tag != YAML_STRING_TAG:
            raise PasswordUpdateError(f"{label} 只能使用字符串 key")
        key = key_node.value
        if key in result:
            raise PasswordUpdateError(f"{label} 存在重复 key: {key}")
        result[key] = value_node
    return result


def _required_mapping_value(node: Node, key: str, label: str) -> Node:
    values = _mapping_items(node, label)
    if key not in values:
        raise PasswordUpdateError(f"{label} 缺少 {key}")
    return values[key]


def _selected_sections(sections: Iterable[str]) -> tuple[str, ...]:
    values = tuple(sections)
    if not values:
        raise PasswordUpdateError("至少需要选择一个平台")
    if len(values) != len(set(values)):
        raise PasswordUpdateError("平台选择不能重复")
    unknown = sorted(set(values) - set(SECTION_ORDER))
    if unknown:
        raise PasswordUpdateError(f"未知平台: {', '.join(unknown)}")
    return tuple(section for section in SECTION_ORDER if section in values)


def _switch_sections(root: Node) -> dict[str, Node]:
    switches_node = _required_mapping_value(root, "switches", "global YAML 顶层")
    if not isinstance(switches_node, SequenceNode):
        raise PasswordUpdateError("global YAML 的 switches 必须是 list")
    sections: dict[str, Node] = {}
    seen_config_families: set[str] = set()
    for index, item in enumerate(switches_node.value, 1):
        for key, value in _mapping_items(item, f"switches[{index}]").items():
            if key in SWITCH_CONFIG_FAMILIES:
                if key in seen_config_families:
                    raise PasswordUpdateError(f"switches 中 {key} 平台定义重复")
                seen_config_families.add(key)
            if key not in SECTION_ORDER:
                continue
            sections[key] = value
    return sections


def _node_reference_counts(root: Node) -> dict[int, int]:
    """Count YAML graph references so password aliases can be rejected."""
    counts: dict[int, int] = {}
    expanded: set[int] = set()

    def visit(node: Node) -> None:
        identity = id(node)
        counts[identity] = counts.get(identity, 0) + 1
        if identity in expanded:
            return
        expanded.add(identity)
        if isinstance(node, MappingNode):
            for key_node, value_node in node.value:
                visit(key_node)
                visit(value_node)
        elif isinstance(node, SequenceNode):
            for child in node.value:
                visit(child)

    visit(root)
    return counts


def _scalar(node: Node, label: str) -> ScalarNode:
    if not isinstance(node, ScalarNode) or node.tag != YAML_STRING_TAG:
        raise PasswordUpdateError(f"{label} 必须是 YAML 字符串标量")
    return node


def _nvos_target(section: str, section_node: Node) -> ScalarTarget:
    system = _required_mapping_value(section_node, "system", f"switches.{section}")
    system_values = _mapping_items(system, f"switches.{section}.system")

    security = system_values.get("security")
    if security is None:
        raise PasswordUpdateError(
            f"switches.{section}.system 缺少 security.password-hardening.state=disabled"
        )
    hardening = _required_mapping_value(
        security, "password-hardening", f"switches.{section}.system.security",
    )
    state = _scalar(
        _required_mapping_value(
            hardening, "state",
            f"switches.{section}.system.security.password-hardening",
        ),
        f"switches.{section}.system.security.password-hardening.state",
    )
    if state.value.strip().casefold() != "disabled":
        raise PasswordUpdateError(
            f"switches.{section}.system.security.password-hardening.state "
            "必须为 disabled，才能安全下发加密密码"
        )

    aaa = _required_mapping_value(system, "aaa", f"switches.{section}.system")
    users = _required_mapping_value(aaa, "user", f"switches.{section}.system.aaa")
    admin = _required_mapping_value(
        users, "admin", f"switches.{section}.system.aaa.user",
    )
    admin_values = _mapping_items(
        admin, f"switches.{section}.system.aaa.user.admin",
    )
    fields = [key for key in ("password", "hashed-password") if key in admin_values]
    if len(fields) != 1:
        raise PasswordUpdateError(
            f"switches.{section}.system.aaa.user.admin 必须且只能包含 "
            "password 或 hashed-password 其中一个"
        )
    field = fields[0]
    expected_field = SWITCH_CREDENTIAL_PATHS[section][-1]
    if field != expected_field:
        raise PasswordUpdateError(
            f"switches.{section} credential field must be {expected_field}"
        )
    return _credential_target(section, section_node)


def _credential_target(section: str, section_node: Node) -> ScalarTarget:
    node = section_node
    label = f"switches.{section}"
    for key in SWITCH_CREDENTIAL_PATHS[section]:
        node = _required_mapping_value(node, key, label)
        label += f".{key}"
    return ScalarTarget(
        section=section,
        field=SWITCH_CREDENTIAL_PATHS[section][-1],
        node=_scalar(node, label),
    )


def locate_password_targets(
    text: str, *, sections: Iterable[str],
) -> tuple[ScalarTarget, ...]:
    """Locate exact scalar spans without serializing or reformatting the YAML."""
    selected = _selected_sections(sections)
    try:
        root = yaml.compose(text, Loader=yaml.SafeLoader)
    except yaml.YAMLError as exc:
        raise PasswordUpdateError(f"01-global.yaml YAML 语法错误: {exc}") from exc
    if root is None:
        raise PasswordUpdateError("01-global.yaml 不能为空")
    available = _switch_sections(root)
    missing = [section for section in selected if section not in available]
    if missing:
        raise PasswordUpdateError(
            f"01-global.yaml 缺少平台: {', '.join(missing)}"
        )

    reference_counts = _node_reference_counts(root)
    targets: list[ScalarTarget] = []
    for section in selected:
        section_node = available[section]
        if section in {"eth", "spx"}:
            targets.append(_credential_target(section, section_node))
        else:
            targets.append(_nvos_target(section, section_node))

    if any(reference_counts.get(id(target.node), 0) != 1 for target in targets):
        raise PasswordUpdateError("密码字段不能使用 YAML anchor/alias 共享标量")
    spans = [
        (target.node.start_mark.index, target.node.end_mark.index)
        for target in targets
    ]
    if len(spans) != len(set(spans)):
        raise PasswordUpdateError("密码字段不能通过 YAML alias 共享同一个标量")
    return tuple(targets)


def _validate_hash(section: str, value: object) -> str:
    if not isinstance(value, str):
        raise PasswordUpdateError(f"{section} 密码哈希必须是字符串")
    method, prefix, label = HASH_METHODS[section]
    del method
    if (
        not value.startswith(prefix)
        or len(value) < len(prefix) + 8
        or len(value) > 512
        or any(ord(character) < 0x21 or ord(character) > 0x7E for character in value)
        or value.count("$") < 3
    ):
        raise PasswordUpdateError(f"{section} 不是合法的 {label} 输出")
    return value


def extract_password_hashes(
    text: str, *, sections: Iterable[str],
) -> dict[str, str]:
    """Return validated password hashes without exposing unrelated YAML data."""
    targets = locate_password_targets(text, sections=sections)
    return {
        target.section: _validate_hash(target.section, target.node.value)
        for target in targets
    }


def rewrite_global_passwords(
    text: str, hashes: dict[str, str], *, sections: Iterable[str],
) -> str:
    """Replace only selected credential scalar spans in a global YAML string."""
    selected = _selected_sections(sections)
    if set(hashes) != set(selected):
        raise PasswordUpdateError("密码哈希集合必须与选择的平台完全一致")
    validated = {
        section: _validate_hash(section, hashes[section])
        for section in selected
    }
    targets = locate_password_targets(text, sections=selected)
    rendered = text
    for target in sorted(
        targets, key=lambda item: item.node.start_mark.index, reverse=True,
    ):
        start = target.node.start_mark.index
        end = target.node.end_mark.index
        replacement = json.dumps(validated[target.section], ensure_ascii=True)
        rendered = rendered[:start] + replacement + rendered[end:]

    verified = locate_password_targets(rendered, sections=selected)
    for target in verified:
        if target.node.value != validated[target.section]:
            raise PasswordUpdateError(
                f"内部校验失败：{target.section} 密码哈希未被精确写入"
            )
    return rendered


def validate_plaintext_password(
    password: str, *, account_names: Iterable[str],
) -> None:
    """Enforce the shared Cumulus/NVOS password-hardening baseline."""
    if not isinstance(password, str):
        raise PasswordUpdateError("密码必须是字符串")
    if not MIN_PASSWORD_LENGTH <= len(password) <= MAX_PASSWORD_LENGTH:
        raise PasswordUpdateError(
            f"密码长度必须为 {MIN_PASSWORD_LENGTH} 到 "
            f"{MAX_PASSWORD_LENGTH} 个字符"
        )
    if any(ord(character) < 0x21 or ord(character) > 0x7E for character in password):
        raise PasswordUpdateError("密码只能包含不带空白的可打印 ASCII 字符")
    if not any(character.islower() for character in password):
        raise PasswordUpdateError("密码至少需要一个小写字母")
    if not any(character.isupper() for character in password):
        raise PasswordUpdateError("密码至少需要一个大写字母")
    if not any(character.isdigit() for character in password):
        raise PasswordUpdateError("密码至少需要一个数字")
    if not any(not character.isalnum() for character in password):
        raise PasswordUpdateError("密码至少需要一个特殊字符")
    lowered = password.casefold()
    for account in account_names:
        name = str(account).strip().casefold()
        if name and name in lowered:
            raise PasswordUpdateError(f"密码不能包含账户名 {account}")


_CRYPT_SALT_ALPHABET = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
_CRYPT_SALT_LEN = 16
_LIBCRYPT_FALLBACK_LOCK = threading.Lock()
LINUX_LIBCRYPT_CANDIDATES = (
    Path("/lib/x86_64-linux-gnu/libcrypt.so.1"),
    Path("/lib/aarch64-linux-gnu/libcrypt.so.1"),
    Path("/usr/lib/x86_64-linux-gnu/libcrypt.so.1"),
    Path("/usr/lib/aarch64-linux-gnu/libcrypt.so.1"),
    Path("/lib64/libcrypt.so.1"),
    Path("/usr/lib64/libcrypt.so.1"),
    Path("/lib/libcrypt.so.1"),
    Path("/usr/lib/libcrypt.so.1"),
)


class _CryptData(ctypes.Structure):
    """8-byte aligned, zero-initialized 128 KiB `struct crypt_data` workspace."""

    _fields_ = [("_words", ctypes.c_uint64 * (LIBXCRYPT_WORKSPACE_SIZE // 8))]


def _ascii_password_bytes(password: str) -> bytes:
    if not isinstance(password, str):
        raise PasswordUpdateError("密码必须是字符串")
    try:
        password_bytes = password.encode("ascii")
    except UnicodeEncodeError as exc:
        raise PasswordUpdateError("密码必须是可打印 ASCII 字符") from exc
    if b"\x00" in password_bytes:
        raise PasswordUpdateError("密码不能包含 NUL 字符")
    return password_bytes


def _random_crypt_salt(length: int = _CRYPT_SALT_LEN) -> str:
    return "".join(secrets.choice(_CRYPT_SALT_ALPHABET) for _ in range(length))


def _mkpasswd_executable() -> str | None:
    """Resolve the preferred Ubuntu whois backend, if one is available."""
    return shutil.which("mkpasswd")


def _openssl_executable() -> str | None:
    """Resolve optional openssl CLI fallback for SHA-512 `$6$` hashing."""
    return shutil.which("openssl")


def _passlib_sha512_crypt():
    """Return `passlib.hash.sha512_crypt` when installed, without DeprecationWarning noise."""
    try:
        with warnings.catch_warnings():
            warnings.filterwarnings("ignore", category=DeprecationWarning)
            from passlib.hash import sha512_crypt  # type: ignore[import-not-found]
    except (ImportError, AttributeError):
        return None
    return sha512_crypt if hasattr(sha512_crypt, "verify") else None


def _stdlib_crypt_module():
    """Return stdlib `crypt` on Python < 3.13 when present and usable."""
    try:
        with warnings.catch_warnings():
            warnings.filterwarnings("ignore", category=DeprecationWarning)
            import crypt as stdlib_crypt
    except ImportError:
        return None
    return stdlib_crypt if callable(getattr(stdlib_crypt, "crypt", None)) else None


def _load_linux_libcrypt():
    """Load system `libcrypt.so.1` on Linux (`BUG-16`, offline Python 3.9–3.13 compatible)."""
    if platform.system() != "Linux":
        return None
    candidates: list[Path] = list(LINUX_LIBCRYPT_CANDIDATES)
    for base_dir in (Path("/lib"), Path("/usr/lib")):
        try:
            for extra in sorted(base_dir.glob("*-linux-gnu/libcrypt.so.1")):
                if extra not in candidates:
                    candidates.append(extra)
        except OSError:
            continue
    rtld_mode = getattr(ctypes, "RTLD_LOCAL", 0)
    seen: set[Path] = set()
    for candidate in candidates:
        try:
            resolved = candidate.resolve(strict=True)
            if resolved in seen:
                continue
            seen.add(resolved)
            meta = resolved.stat()
        except OSError:
            continue
        if not stat.S_ISREG(meta.st_mode) or meta.st_size <= 0:
            continue
        if meta.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            continue
        try:
            return ctypes.CDLL(str(resolved), mode=rtld_mode, use_errno=True)
        except OSError:
            continue
    try:
        return ctypes.CDLL("libcrypt.so.1", mode=rtld_mode, use_errno=True)
    except OSError:
        return None


def _call_posix_libcrypt(library, password_bytes: bytes, setting_bytes: bytes) -> str:
    """Invoke `crypt_r` (thread-safe preferred) or fallback `crypt` with strict NULL/`*` checks."""
    crypt_r = getattr(library, "crypt_r", None)
    crypt_fn = getattr(library, "crypt", None) if crypt_r is None else None
    if crypt_r is None and crypt_fn is None:
        raise PasswordUpdateError("libcrypt.so.1 缺少 crypt_r/crypt 能力")

    password_buffer = ctypes.create_string_buffer(password_bytes)
    workspace = _CryptData() if crypt_r is not None else None
    try:
        try:
            if crypt_r is not None:
                crypt_r.argtypes = (ctypes.c_char_p, ctypes.c_char_p, ctypes.c_void_p)
                crypt_r.restype = ctypes.c_char_p
                assert workspace is not None
                raw = crypt_r(password_buffer, setting_bytes, ctypes.byref(workspace))
            else:
                assert crypt_fn is not None
                crypt_fn.argtypes = (ctypes.c_char_p, ctypes.c_char_p)
                crypt_fn.restype = ctypes.c_char_p
                with _LIBCRYPT_FALLBACK_LOCK:
                    raw = crypt_fn(password_buffer, setting_bytes)
        except (AttributeError, OSError, TypeError, ctypes.ArgumentError) as exc:
            raise PasswordUpdateError("调用 libcrypt.so.1 crypt_r/crypt 失败") from exc

        if not raw:
            raise PasswordUpdateError("libcrypt.so.1 crypt_r/crypt 返回 NULL 空指针")
        raw_bytes = bytes(raw)
        if raw_bytes.startswith(b"*"):
            raise PasswordUpdateError("libcrypt.so.1 拒绝所请求的哈希算法或盐参数")
        try:
            return raw_bytes.decode("ascii")
        except UnicodeDecodeError as exc:
            raise PasswordUpdateError("libcrypt.so.1 返回了非 ASCII 密码哈希") from exc
    finally:
        ctypes.memset(password_buffer, 0, ctypes.sizeof(password_buffer))
        if workspace is not None:
            ctypes.memset(ctypes.byref(workspace), 0, ctypes.sizeof(workspace))


def _validate_libxcrypt_candidate(candidate: Path, cellar_root: Path) -> Path:
    """Accept only one immutable regular dylib below Homebrew's libxcrypt Cellar."""
    try:
        candidate_metadata = candidate.lstat()
    except OSError as exc:
        raise PasswordUpdateError(
            f"libxcrypt 路径不可读取：{candidate}"
        ) from exc
    if (
        not stat.S_ISREG(candidate_metadata.st_mode)
        or candidate_metadata.st_nlink != 1
    ):
        raise PasswordUpdateError(
            "Homebrew libxcrypt 必须是 single-link regular file，不能是 symlink"
        )
    try:
        resolved_cellar = cellar_root.resolve(strict=True)
        resolved = candidate.resolve(strict=True)
        resolved.relative_to(resolved_cellar)
        metadata = resolved.stat()
    except (OSError, ValueError) as exc:
        raise PasswordUpdateError(
            "Homebrew libxcrypt 必须解析到受信的 Cellar/libxcrypt 目录"
        ) from exc
    if (
        not stat.S_ISREG(metadata.st_mode)
        or metadata.st_nlink != 1
        or metadata.st_size <= 0
    ):
        raise PasswordUpdateError(
            "Homebrew libxcrypt 必须是非空 single-link regular file"
        )
    if metadata.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise PasswordUpdateError(
            "Homebrew libxcrypt 权限不安全：不能允许 group/other writable"
        )
    return resolved


def _homebrew_libxcrypt_path() -> Path | None:
    """Resolve the fixed Homebrew libxcrypt dylib on macOS without env lookup."""
    if platform.system() != "Darwin":
        return None
    for candidate, cellar_root in HOMEBREW_LIBXCRYPT_CANDIDATES:
        try:
            candidate.lstat()
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise PasswordUpdateError(
                f"libxcrypt 路径不可读取：{candidate}"
            ) from exc
        return _validate_libxcrypt_candidate(candidate, cellar_root)
    return None


def _load_libxcrypt(path: Path):
    """Load only the already-validated dylib and bind reentrant crypt APIs."""
    try:
        library = ctypes.CDLL(
            str(path), mode=getattr(ctypes, "RTLD_LOCAL", 0), use_errno=True,
        )
        library.crypt_gensalt_rn.argtypes = (
            ctypes.c_char_p,
            ctypes.c_ulong,
            ctypes.c_void_p,
            ctypes.c_int,
            ctypes.c_char_p,
            ctypes.c_int,
        )
        library.crypt_gensalt_rn.restype = ctypes.c_char_p
        library.crypt_rn.argtypes = (
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_void_p,
            ctypes.c_int,
        )
        library.crypt_rn.restype = ctypes.c_char_p
    except (AttributeError, OSError) as exc:
        raise PasswordUpdateError(
            "Homebrew libxcrypt 缺少 crypt_gensalt_rn/crypt_rn 能力"
        ) from exc
    return library


def _validate_backend_hash(output: object, method: str, backend: str) -> str:
    methods = {
        "sha-512": ("$6$", "SHA-512 crypt"),
        "yescrypt": ("$y$", "yescrypt"),
    }
    prefix, label = methods[method]
    if (
        not isinstance(output, str)
        or not output.startswith(prefix)
        or "\n" in output
        or "\r" in output
        or len(output) < len(prefix) + 8
        or len(output) > 512
        or any(ord(character) < 0x21 or ord(character) > 0x7E for character in output)
        or output.count("$") < 3
    ):
        raise PasswordUpdateError(
            f"{backend} 返回了无效的 {label} 密码哈希"
        )
    return output


def _hash_password_mkpasswd(password: str, method: str, executable: str) -> str:
    """Hash via whois/mkpasswd while keeping the secret out of argv."""
    label = {
        "sha-512": "SHA-512 crypt",
        "yescrypt": "yescrypt",
    }[method]
    command = [
        executable,
        f"--method={method}",
        "--password-fd=0",
    ]
    environment = os.environ.copy()
    environment.pop("MKPASSWD_OPTIONS", None)
    try:
        completed = subprocess.run(
            command,
            input=password + "\n",
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=environment,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise PasswordUpdateError(
            f"mkpasswd 无法生成 {label} 密码哈希"
        ) from exc
    if completed.returncode != 0:
        raise PasswordUpdateError(
            f"mkpasswd 不支持或无法生成 {label} 密码哈希；"
            "请确认安装的是 whois 包提供的 mkpasswd"
        )
    return _validate_backend_hash(completed.stdout.strip(), method, "mkpasswd")


def _hash_password_libxcrypt(password: str, method: str, path: Path) -> str:
    """Hash and verify via Homebrew libxcrypt reentrant APIs on macOS."""
    prefixes = {"sha-512": b"$6$", "yescrypt": b"$y$"}
    password_bytes = _ascii_password_bytes(password)

    library = _load_libxcrypt(path)
    password_buffer = ctypes.create_string_buffer(password_bytes)
    entropy_buffer = ctypes.create_string_buffer(
        secrets.token_bytes(LIBXCRYPT_RANDOM_SIZE), LIBXCRYPT_RANDOM_SIZE,
    )
    salt_buffer = ctypes.create_string_buffer(LIBXCRYPT_SALT_BUFFER_SIZE)
    hash_workspace = ctypes.create_string_buffer(LIBXCRYPT_WORKSPACE_SIZE)
    verify_workspace = ctypes.create_string_buffer(LIBXCRYPT_WORKSPACE_SIZE)
    try:
        setting = library.crypt_gensalt_rn(
            prefixes[method],
            0,
            entropy_buffer,
            LIBXCRYPT_RANDOM_SIZE,
            salt_buffer,
            LIBXCRYPT_SALT_BUFFER_SIZE,
        )
        if not setting:
            raise PasswordUpdateError(
                f"Homebrew libxcrypt 无法生成 {method} 随机盐"
            )
        generated = library.crypt_rn(
            password_buffer,
            setting,
            hash_workspace,
            LIBXCRYPT_WORKSPACE_SIZE,
        )
        if not generated:
            raise PasswordUpdateError(
                f"Homebrew libxcrypt 无法生成 {method} 密码哈希"
            )
        try:
            output = bytes(generated).decode("ascii")
        except (UnicodeDecodeError, TypeError) as exc:
            raise PasswordUpdateError(
                "Homebrew libxcrypt 返回了非 ASCII 密码哈希"
            ) from exc
        output = _validate_backend_hash(output, method, "Homebrew libxcrypt")

        verified = library.crypt_rn(
            password_buffer,
            output.encode("ascii"),
            verify_workspace,
            LIBXCRYPT_WORKSPACE_SIZE,
        )
        try:
            verified_output = bytes(verified).decode("ascii") if verified else ""
        except (UnicodeDecodeError, TypeError):
            verified_output = ""
        if not hmac.compare_digest(verified_output, output):
            raise PasswordUpdateError(
                "Homebrew libxcrypt 生成结果的反向校验失败"
            )
        return output
    finally:
        for buffer in (
            password_buffer,
            entropy_buffer,
            salt_buffer,
            hash_workspace,
            verify_workspace,
        ):
            ctypes.memset(buffer, 0, ctypes.sizeof(buffer))


def _hash_password_passlib(password: str, handler) -> str:
    """Hash and verify `$6$` SHA-512 crypt via `passlib.hash.sha512_crypt`."""
    _ascii_password_bytes(password)
    try:
        output = handler.using(rounds=5000).hash(password)
    except Exception as exc:
        raise PasswordUpdateError("passlib 无法生成 SHA-512 crypt 密码哈希") from exc
    output = _validate_backend_hash(output, "sha-512", "passlib")
    try:
        ok = bool(handler.verify(password, output))
    except Exception:
        ok = False
    if not ok:
        raise PasswordUpdateError("passlib 生成结果的反向校验失败")
    return output


def _try_hash_password_stdlib_crypt(password: str, crypt_mod) -> str | None:
    """Try stdlib `crypt.crypt` for `$6$`; return None when OS `crypt` lacks SHA-512."""
    _ascii_password_bytes(password)
    salt = _random_crypt_salt()
    setting = f"$6${salt}$"
    try:
        generated = crypt_mod.crypt(password, setting)
    except Exception:
        return None
    if not isinstance(generated, str) or not generated.startswith(setting) or len(generated) <= len(setting):
        return None
    output = _validate_backend_hash(generated, "sha-512", "stdlib crypt")
    verified = crypt_mod.crypt(password, output)
    if not isinstance(verified, str) or not hmac.compare_digest(verified, output):
        raise PasswordUpdateError("stdlib crypt 生成结果的反向校验失败")
    return output


def _hash_password_linux_libcrypt(password: str, library) -> str:
    """Hash and verify `$6$` SHA-512 crypt via `libcrypt.so.1` (`crypt_r` / `crypt`)."""
    password_bytes = _ascii_password_bytes(password)
    salt = _random_crypt_salt()
    setting_bytes = f"$6${salt}$".encode("ascii")
    output = _call_posix_libcrypt(library, password_bytes, setting_bytes)
    output = _validate_backend_hash(output, "sha-512", "libcrypt.so.1")
    verified = _call_posix_libcrypt(library, password_bytes, output.encode("ascii"))
    if not hmac.compare_digest(verified, output):
        raise PasswordUpdateError("libcrypt.so.1 生成结果的反向校验失败")
    return output


def _try_hash_password_openssl(password: str, executable: str, *, salt: str | None = None) -> str | None:
    """Try `openssl passwd -6 -salt <salt> -stdin`; return None if OpenSSL/LibreSSL lacks `-6`."""
    _ascii_password_bytes(password)
    eff_salt = salt if salt is not None else _random_crypt_salt()
    command = [executable, "passwd", "-6", "-salt", eff_salt, "-stdin"]
    try:
        completed = subprocess.run(
            command,
            input=password + "\n",
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if completed.returncode != 0:
        return None
    output = _validate_backend_hash(completed.stdout.strip(), "sha-512", "openssl")
    if salt is None:
        verify_out = _try_hash_password_openssl(password, executable, salt=eff_salt)
        if verify_out is None or not hmac.compare_digest(verify_out, output):
            raise PasswordUpdateError("openssl 生成结果的反向校验失败")
    return output


def _missing_hash_backend_error() -> PasswordUpdateError:
    return PasswordUpdateError(
        "未找到可用密码哈希后端：Ubuntu 24.04 请安装 whois 包提供的 "
        "mkpasswd（SHA-512 亦支持离线 libcrypt.so.1 / passlib / openssl）；"
        "macOS 请运行 brew install libxcrypt"
    )


def _select_sha512_fallback_backend() -> tuple[str, object] | None:
    """Resolve an offline SHA-512 `$6$` backend when `mkpasswd` and Homebrew `libxcrypt` are absent."""
    passlib_handler = _passlib_sha512_crypt()
    if passlib_handler is not None:
        return ("passlib", passlib_handler)
    crypt_mod = _stdlib_crypt_module()
    if crypt_mod is not None:
        probe = _try_hash_password_stdlib_crypt("http-mkpasswd-capability-probe", crypt_mod)
        if probe is not None:
            return ("stdlib-crypt", crypt_mod)
    linux_lib = _load_linux_libcrypt()
    if linux_lib is not None:
        return ("libcrypt.so.1", linux_lib)
    openssl_exe = _openssl_executable()
    if openssl_exe is not None:
        probe = _try_hash_password_openssl("http-mkpasswd-capability-probe", openssl_exe)
        if probe is not None:
            return (openssl_exe, openssl_exe)
    return None


def hash_password(password: str, method: str) -> str:
    """Hash with preferred mkpasswd, Homebrew libxcrypt, or offline SHA-512 `$6$` fallbacks."""
    if method not in {"sha-512", "yescrypt"}:
        raise PasswordUpdateError(f"不支持的密码哈希算法: {method}")
    executable = _mkpasswd_executable()
    if executable:
        return _hash_password_mkpasswd(password, method, executable)
    library_path = _homebrew_libxcrypt_path()
    if library_path is not None:
        return _hash_password_libxcrypt(password, method, library_path)
    if method == "sha-512":
        passlib_handler = _passlib_sha512_crypt()
        if passlib_handler is not None:
            return _hash_password_passlib(password, passlib_handler)
        crypt_mod = _stdlib_crypt_module()
        if crypt_mod is not None:
            out = _try_hash_password_stdlib_crypt(password, crypt_mod)
            if out is not None:
                return out
        linux_lib = _load_linux_libcrypt()
        if linux_lib is not None:
            return _hash_password_linux_libcrypt(password, linux_lib)
        openssl_exe = _openssl_executable()
        if openssl_exe is not None:
            out = _try_hash_password_openssl(password, openssl_exe)
            if out is not None:
                return out
    raise _missing_hash_backend_error()


def verify_password(password: str, expected_hash: str) -> bool:
    """Constant-time verification of `password` against a `$6$` SHA-512 or `$y$` yescrypt hash."""
    password_bytes = _ascii_password_bytes(password)
    if not isinstance(expected_hash, str):
        raise PasswordUpdateError("预期密码哈希必须是字符串")
    if expected_hash.startswith("$6$"):
        method = "sha-512"
    elif expected_hash.startswith("$y$"):
        method = "yescrypt"
    else:
        raise PasswordUpdateError("仅支持校验 $6$ (SHA-512 crypt) 或 $y$ (yescrypt) 密码哈希")
    expected = _validate_backend_hash(expected_hash, method, "expected_hash")

    library_path = _homebrew_libxcrypt_path()
    if library_path is not None:
        library = _load_libxcrypt(library_path)
        pw_buf = ctypes.create_string_buffer(password_bytes)
        ws_buf = ctypes.create_string_buffer(LIBXCRYPT_WORKSPACE_SIZE)
        try:
            computed_raw = library.crypt_rn(pw_buf, expected.encode("ascii"), ws_buf, LIBXCRYPT_WORKSPACE_SIZE)
            computed = bytes(computed_raw).decode("ascii") if computed_raw else ""
        except (UnicodeDecodeError, TypeError):
            computed = ""
        finally:
            ctypes.memset(pw_buf, 0, ctypes.sizeof(pw_buf))
            ctypes.memset(ws_buf, 0, ctypes.sizeof(ws_buf))
        return hmac.compare_digest(computed, expected)

    if method == "sha-512":
        passlib_handler = _passlib_sha512_crypt()
        if passlib_handler is not None:
            try:
                return bool(passlib_handler.verify(password, expected))
            except Exception as exc:
                raise PasswordUpdateError("passlib 校验密码哈希失败") from exc
        crypt_mod = _stdlib_crypt_module()
        if crypt_mod is not None:
            try:
                cand = crypt_mod.crypt(password, expected)
            except Exception:
                cand = None
            if isinstance(cand, str) and cand.startswith("$6$"):
                return hmac.compare_digest(cand, expected)

    linux_lib = _load_linux_libcrypt()
    if linux_lib is not None:
        try:
            computed = _call_posix_libcrypt(linux_lib, password_bytes, expected.encode("ascii"))
        except PasswordUpdateError:
            return False
        return hmac.compare_digest(computed, expected)

    if method == "sha-512":
        body = expected[len("$6$"):]
        salt_spec, _sep, _checksum = body.rpartition("$")
        executable = _mkpasswd_executable()
        if executable and salt_spec:
            env = os.environ.copy()
            env.pop("MKPASSWD_OPTIONS", None)
            completed = subprocess.run(
                [executable, "--method=sha-512", f"--salt={salt_spec}", "--password-fd=0"],
                input=password + "\n",
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
                timeout=30,
                check=False,
            )
            if completed.returncode == 0:
                return hmac.compare_digest(completed.stdout.strip(), expected)
        openssl_exe = _openssl_executable()
        if openssl_exe and salt_spec and not salt_spec.startswith("rounds="):
            cand = _try_hash_password_openssl(password, openssl_exe, salt=salt_spec)
            if cand is not None:
                return hmac.compare_digest(cand, expected)

    raise _missing_hash_backend_error()


def validate_hash_backend(sections: Iterable[str]) -> str:
    """Prove all selected methods before reading an operator secret."""
    selected = _selected_sections(sections)
    methods = tuple(dict.fromkeys(HASH_METHODS[section][0] for section in selected))
    executable = _mkpasswd_executable()
    library_path = None if executable else _homebrew_libxcrypt_path()
    backend_label: str | None = (
        executable if executable is not None else (str(library_path) if library_path is not None else None)
    )
    if backend_label is None:
        if "yescrypt" in methods:
            raise _missing_hash_backend_error()
        fallback = _select_sha512_fallback_backend()
        if fallback is None:
            raise _missing_hash_backend_error()
        backend_label = fallback[0]
    for method in methods:
        # This fixed public value is only a capability probe. It verifies the
        # backend without touching an operator password or printing any hash.
        hash_password("http-mkpasswd-capability-probe", method)
    return backend_label


def _read_regular_snapshot(path: Path) -> FileSnapshot:
    flags = os.O_RDONLY
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise PasswordUpdateError(
            f"{path} 必须是存在的 regular file，不能是 symlink"
        ) from exc
    try:
        metadata = os.fstat(descriptor)
        path_metadata = os.lstat(path)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or not stat.S_ISREG(path_metadata.st_mode)
            or metadata.st_nlink != 1
            or path_metadata.st_nlink != 1
            or (metadata.st_dev, metadata.st_ino)
            != (path_metadata.st_dev, path_metadata.st_ino)
        ):
            raise PasswordUpdateError(
                f"{path} 必须是 single-link regular file，不能是 symlink"
            )
        if metadata.st_size > MAX_GLOBAL_SIZE:
            raise PasswordUpdateError(
                f"{path} 超过 {MAX_GLOBAL_SIZE} bytes，拒绝作为 global YAML"
            )
        chunks: list[bytes] = []
        remaining = MAX_GLOBAL_SIZE + 1
        while remaining:
            chunk = os.read(descriptor, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
        if len(data) > MAX_GLOBAL_SIZE:
            raise PasswordUpdateError(
                f"{path} 超过 {MAX_GLOBAL_SIZE} bytes，拒绝作为 global YAML"
            )
    finally:
        os.close(descriptor)
    return FileSnapshot(
        data=data,
        metadata=metadata,
        sha256=hashlib.sha256(data).hexdigest(),
    )


def _assert_unchanged(path: Path, expected: FileSnapshot) -> None:
    current = _read_regular_snapshot(path)
    if (
        (current.metadata.st_dev, current.metadata.st_ino)
        != (expected.metadata.st_dev, expected.metadata.st_ino)
        or current.sha256 != expected.sha256
        or current.data != expected.data
    ):
        raise PasswordUpdateError(
            "01-global.yaml 在生成密码哈希期间已被其他进程修改，拒绝覆盖"
        )


def _atomic_replace(path: Path, expected: FileSnapshot, content: bytes) -> None:
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.", dir=path.parent,
    )
    temporary = Path(temporary_name)
    try:
        try:
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(content)
                handle.flush()
                os.fsync(handle.fileno())
                os.fchmod(handle.fileno(), stat.S_IMODE(expected.metadata.st_mode))
                if (
                    expected.metadata.st_uid != os.geteuid()
                    or expected.metadata.st_gid != os.getegid()
                ):
                    try:
                        os.fchown(
                            handle.fileno(),
                            expected.metadata.st_uid,
                            expected.metadata.st_gid,
                        )
                    except PermissionError as exc:
                        raise PasswordUpdateError(
                            "无法保留 01-global.yaml 的 owner/group，拒绝替换"
                        ) from exc
        except BaseException:
            if temporary.exists():
                temporary.unlink()
            raise

        _assert_unchanged(path, expected)
        os.replace(temporary, path)
        directory_flags = os.O_RDONLY
        if hasattr(os, "O_DIRECTORY"):
            directory_flags |= os.O_DIRECTORY
        directory_descriptor = os.open(path.parent, directory_flags)
        try:
            os.fsync(directory_descriptor)
        finally:
            os.close(directory_descriptor)
    finally:
        if temporary.exists():
            temporary.unlink()


def update_global_file(
    path: Path, hashes: dict[str, str], *, sections: Iterable[str], dry_run: bool,
) -> UpdateResult:
    """Preview or atomically update one validated global file."""
    path = Path(path)
    selected = _selected_sections(sections)
    snapshot = _read_regular_snapshot(path)
    try:
        source = snapshot.data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PasswordUpdateError("01-global.yaml 必须是 UTF-8") from exc
    rendered = rewrite_global_passwords(source, hashes, sections=selected)
    output = rendered.encode("utf-8")
    after_sha256 = hashlib.sha256(output).hexdigest()
    if not dry_run:
        _atomic_replace(path, snapshot, output)
        committed = _read_regular_snapshot(path)
        if committed.sha256 != after_sha256 or committed.data != output:
            raise PasswordUpdateError("01-global.yaml 原子写入后的 SHA-256 校验失败")
    return UpdateResult(
        path=path,
        sections=selected,
        before_sha256=snapshot.sha256,
        after_sha256=after_sha256,
        changed=snapshot.data != output,
        dry_run=dry_run,
    )


def resolve_global_file(
    value: str | None = None,
    *,
    root: Path = ROOT,
    day0: Path | None = None,
    caller_file: str | Path = __file__,
) -> Path:
    """Resolve an explicit or active project (`REQ19` / `REQ23`) to a safe, regular 01-global.yaml."""
    root = Path(root).resolve(strict=True)
    effective_day0 = Path(day0).resolve(strict=True) if day0 is not None else (root / "DAY0-Prepare").resolve(strict=True)
    if value is None:
        try:
            candidate = project_loader.resolve_project_dir(
                cli_project=None,
                caller_file=caller_file,
                http_root=root,
            )
        except project_loader.ProjectResolutionError as exc:
            raise PasswordUpdateError(str(exc)) from exc
    else:
        raw = Path(value).expanduser()
        if raw.is_absolute():
            candidate = raw
        else:
            direct = root / raw
            candidate = direct if direct.is_dir() else effective_day0 / raw
    try:
        project = candidate.resolve(strict=True)
        project.relative_to(effective_day0)
    except (OSError, ValueError) as exc:
        raise PasswordUpdateError(
            f"项目必须位于 {effective_day0} (DAY0-Prepare) 下: {candidate}"
        ) from exc
    if project == effective_day0 or project.name == "template" or not project.is_dir():
        raise PasswordUpdateError(f"不是可更新的 DAY0 项目目录: {project}")
    devices = project / DEVICES_FILENAME
    try:
        devices_metadata = devices.lstat()
    except OSError as exc:
        raise PasswordUpdateError(f"项目缺少 {DEVICES_FILENAME}: {project}") from exc
    if not stat.S_ISREG(devices_metadata.st_mode):
        raise PasswordUpdateError(f"{devices} 必须是 regular file")
    global_file = project / GLOBAL_FILENAME
    _read_regular_snapshot(global_file)
    return global_file


def _prompt_password(
    label: str, *, account_names: Iterable[str], reader=getpass.getpass,
) -> str:
    password = reader(f"{label} 新密码: ")
    validate_plaintext_password(password, account_names=account_names)
    confirmation = reader(f"再次输入 {label} 新密码: ")
    if not hmac.compare_digest(password, confirmation):
        raise PasswordUpdateError(f"两次输入的 {label} 密码不一致")
    return password


def _passwords_for_sections(
    sections: tuple[str, ...], *, same_password: bool,
    reader=getpass.getpass,
) -> dict[str, str]:
    if same_password:
        if len(sections) < 2:
            raise PasswordUpdateError("--same-password 只能用于同时选择多个系统")
        account_names = []
        if {"eth", "spx"} & set(sections):
            account_names.append("cumulus")
        if {"ib", "nvl"} & set(sections):
            account_names.append("admin")
        password = _prompt_password(
            "所选系统共用", account_names=account_names, reader=reader,
        )
        return {section: password for section in sections}

    labels = {
        "spx": "Cumulus (spx / SHA-512 crypt)",
        "eth": "Cumulus (eth / SHA-512 crypt)",
        "ib": "NVOS IB (ib / yescrypt)",
        "nvl": "NVOS NVLink (nvl / yescrypt)",
    }
    accounts = {"spx": ("cumulus",), "eth": ("cumulus",), "ib": ("admin",), "nvl": ("admin",)}
    result: dict[str, str] = {}
    for section in sections:
        result[section] = _prompt_password(
            labels[section], account_names=accounts[section], reader=reader,
        )
    return result


def _hashes_for_sections(
    sections: tuple[str, ...], passwords: dict[str, str],
) -> dict[str, str]:
    # IB and NVLink intentionally receive independent salts even when they use
    # the same plaintext password.
    return {
        section: hash_password(passwords[section], HASH_METHODS[section][0])
        for section in sections
    }


def rotate_project_passwords(
    project: str | Path | None = None,
    *,
    platform: str = "all",
    same_password: bool = False,
    dry_run: bool = False,
    root: Path = ROOT,
    day0: Path | None = DAY0,
    caller_file: str | Path = __file__,
    lock_already_held: bool = False,
    reader=None,
) -> UpdateResult:
    """Prompt, hash, and update one project for the CLI or the load workflow."""
    global_file = resolve_global_file(
        None if project is None else str(project),
        root=root,
        day0=day0,
        caller_file=caller_file,
    )
    sections = _sections_from_platform(platform)
    # Reject missing fields, duplicate keys, aliases, or incompatible NVOS
    # hardening before asking the operator to disclose any password.
    preflight = _read_regular_snapshot(global_file)
    try:
        preflight_text = preflight.data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PasswordUpdateError("01-global.yaml 必须是 UTF-8") from exc
    if platform == "all":
        try:
            doc = yaml.safe_load(preflight_text)
        except yaml.YAMLError as exc:
            raise PasswordUpdateError(f"01-global.yaml YAML 语法错误: {exc}") from exc
        if isinstance(doc, dict) and isinstance(doc.get("switches"), list) and any(
                isinstance(item, dict) and isinstance(item.get("spx"), dict) and
                "system" in item["spx"] for item in doc["switches"]):
            sections = SECTION_ORDER
    locate_password_targets(preflight_text, sections=sections)
    validate_hash_backend(sections)
    password_reader = reader if reader is not None else getpass.getpass
    passwords = _passwords_for_sections(
        sections, same_password=same_password, reader=password_reader,
    )
    try:
        hashes = _hashes_for_sections(sections, passwords)
    finally:
        passwords.clear()
    try:
        if lock_already_held:
            return update_global_file(
                global_file, hashes, sections=sections, dry_run=dry_run,
            )
        with deployment_lock(root, dry_run=dry_run):
            if not dry_run:
                stop_native_ztp_monitors(Path(root))
            return update_global_file(
                global_file, hashes, sections=sections, dry_run=dry_run,
            )
    finally:
        hashes.clear()


def selected_cli_project(args: argparse.Namespace) -> str | None:
    """Return the resolved CLI project selector (`-p/--project` or positional `project_pos`, else None)."""
    flag_val = getattr(args, "project", None)
    pos_val = getattr(args, "project_pos", None)
    return flag_val if flag_val is not None else pos_val


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = cli_args.create_parser(
        description=(
            "交互式生成 Cumulus SHA-512 crypt 与 NVOS yescrypt 密码哈希，"
            "并原子更新项目 01-global.yaml"
        ),
    )
    proj_group = parser.add_mutually_exclusive_group()
    cli_args.add_project_arg(parser, dest="project", mutex_group=proj_group)
    proj_group.add_argument(
        "project_pos",
        nargs="?",
        default=None,
        metavar="project",
        type=cli_args._non_empty_expr("project"),
        help=(
            "可选历史位置参数：DAY0-Prepare 下的项目名或项目目录路径。"
            "取值格式：非空字符串。未传时按三级优先级读取同目录 project-files 或 DAY0-Prepare/activate-project。"
            "约束：严禁与 -p / --project 同时传入。"
        ),
    )
    parser.add_argument(
        "--platform",
        choices=("all", "cumulus", "eth", "spx", "ib", "nvl", "nvos"),
        default="all",
        help=(
            "指定密码哈希更新平台范围。可选值：all（Cumulus+IB+NVLink 全部）、cumulus/eth（Ethernet）、spx（独立 SPX）、"
            "ib（NVOS IB）、nvl（NVOS NVLink）、nvos（同时选择 IB 与 NVLink）。默认值：all。"
            "约束：单平台选择不可配合 --same-password。"
        ),
    )
    parser.add_argument(
        "--same-password",
        action="store_true",
        help=(
            "为所选多个交换机系统只交互输入一次明文密码并分别独立加盐生成哈希。取值格式：布尔开关。"
            "默认关闭（按每个系统分别提示输入）。约束：仅当所选平台包含 2 个及以上系统时可用。"
        ),
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help=(
            "完成项目定位、密码策略校验、哈希生成自检与 YAML AST 校验，但不修改磁盘文件。取值格式：布尔开关。"
            "默认关闭。约束：不停服、不覆盖 01-global.yaml。"
        ),
    )
    return parser.parse_args(argv)


def _sections_from_platform(platform: str) -> tuple[str, ...]:
    selections = {
        "all": ("eth", "ib", "nvl"),
        "cumulus": ("eth",),
        "eth": ("eth",),
        "spx": ("spx",),
        "ib": ("ib",),
        "nvl": ("nvl",),
        "nvos": ("ib", "nvl"),
    }
    try:
        return selections[platform]
    except KeyError as exc:
        raise PasswordUpdateError(f"未知平台: {platform}") from exc


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        result = rotate_project_passwords(
            selected_cli_project(args),
            platform=args.platform,
            same_password=args.same_password,
            dry_run=args.dry_run,
        )
    except (PasswordUpdateError, DeploymentLockError, RuntimeContractError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1
    except (EOFError, KeyboardInterrupt):
        print("\n[ERROR] 密码更新已取消", file=sys.stderr)
        return 130

    algorithms = ", ".join(
        f"{section}={HASH_METHODS[section][2]}" for section in result.sections
    )
    prefix = "[DRY-RUN] 校验通过，未写入" if result.dry_run else "[OK] 已原子更新"
    print(f"{prefix}: {result.path}")
    print(f"[INFO] algorithms: {algorithms}")
    print(f"[INFO] before SHA-256: {result.before_sha256}")
    print(f"[INFO] after SHA-256:  {result.after_sha256}")
    if not result.dry_run:
        print("[NEXT] global 已变化；同步时必须显式选择 runtime，并按同一后端重新发布：")
        print(
            "[NEXT] Native/systemd：先用 sync-code.py --runtime native，同步成功后执行 "
            "DAY0-Prepare/11-load.py"
        )
        print(
            "[NEXT] Docker/Supervisor：先用 sync-code.py --runtime docker；source write 后"
            "执行 infra/docker/deploy.sh deploy，或对匹配 live 来源身份链的已验证镜像执行 "
            "deploy-preloaded <IMAGE_ID>；source write 后不得执行 load"
        )
        print(
            "[NEXT] 重新发布只会生成并提交新配置；既有设备仍需显式执行 "
            "manual ZTP/重新部署，密码变更才会下发"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
