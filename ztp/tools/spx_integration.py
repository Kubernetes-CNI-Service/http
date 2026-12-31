#!/usr/bin/env python3
"""Fabric Studio (`eth` + `spx`) offline integration, `Y22-2` loopback remapping,
and `R22-4` dual-salt external YAML credential verification (`v3.1.22` `P1`).

Strict zero-modification boundary (Owner 2026-12-17):
- `ztp/tools/spx_config/` is an unmodified copy of `src/spx_config/`.
- All input isolation (`TemporaryDirectory`), `04-device-aliases.csv` 3-column
  `Generator Name` alignment, `01-global.yaml` + `02-devices_config.csv` managed
  base merging, `Y22-2` snapshot `lo_ip` replacement, per-network `import-configs`
  lookup, and `R22-4` external YAML hash verification live here.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
import copy
import ctypes
from dataclasses import dataclass, replace as dc_replace
import getpass
import glob
import hashlib
import html
import hmac
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import secrets
import shutil
import stat
import sys
import tempfile
import types
from typing import Callable, Optional

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
TOOLS_DIR = REPO_ROOT / "tools"
ZTP_TOOLS_DIR = REPO_ROOT / "ztp" / "tools"
for _p in (str(REPO_ROOT), str(TOOLS_DIR), str(ZTP_TOOLS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import tools.device_identity as device_identity  # noqa: E402
from tools.cumulus_aaa import legacy_yaml_scalar_string, normalized_eth_users  # noqa: E402
from tools.ntp_servers import nvue_server_mapping, parse_ntp_servers  # noqa: E402
from tools.project_contract import (  # noqa: E402
    SWITCH_CONFIG_FAMILIES,
    normalize_fabricstudio_web_url,
    normalize_switch_yaml_file_policy,
)

BATCH_DIR_RE = re.compile(r"\A\d{8}_\d{6}\Z", flags=re.ASCII)
_CRYPT64 = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
_SHA512_TRANSPOSE = (
    (0, 21, 42), (22, 43, 1), (44, 2, 23), (3, 24, 45), (25, 46, 4),
    (47, 5, 26), (6, 27, 48), (28, 49, 7), (50, 8, 29), (9, 30, 51),
    (31, 52, 10), (53, 11, 32), (12, 33, 54), (34, 55, 13), (56, 14, 35),
    (15, 36, 57), (37, 58, 16), (59, 17, 38), (18, 39, 60), (40, 61, 19),
    (62, 20, 41),
)
_SHA512_CRYPT_RE = re.compile(
    r"\A\$6\$(?:rounds=([1-9][0-9]{3,8})\$)?([./A-Za-z0-9]{1,16})\$([./A-Za-z0-9]{86})\Z"
)
_LIBXCRYPT_MACOS_PATHS = (
    Path("/opt/homebrew/opt/libxcrypt/lib/libcrypt.2.dylib"),
    Path("/usr/local/opt/libxcrypt/lib/libcrypt.2.dylib"),
)


class SpxIntegrationError(ValueError):
    """Raised when Fabric Studio generation, merge, or R22-4 check fails closed."""


def _b64_crypt(b2: int, b1: int, b0: int, n: int) -> str:
    w = (b2 << 16) | (b1 << 8) | b0
    out: list[str] = []
    for _ in range(n):
        out.append(_CRYPT64[w & 0x3F])
        w >>= 6
    return "".join(out)


def pure_sha512_crypt(password: str | bytes, salt: str, rounds: Optional[int] = None) -> str:
    """Ulrich Drepper SHA-512 crypt (`$6$`) in pure Python stdlib (`hashlib.sha512`)."""
    pw_bytes = password.encode("utf-8") if isinstance(password, str) else bytes(password)
    salt_clean = salt[:16]
    if not re.fullmatch(r"[./A-Za-z0-9]{1,16}", salt_clean):
        raise SpxIntegrationError(f"invalid SHA-512 crypt salt: {salt!r}")
    salt_bytes = salt_clean.encode("ascii")
    eff_rounds = 5000 if rounds is None else max(1000, min(999_999_999, int(rounds)))

    ctx_b = hashlib.sha512(pw_bytes + salt_bytes + pw_bytes).digest()
    ctx_a = hashlib.sha512(pw_bytes + salt_bytes)
    plen = len(pw_bytes)
    full, rem = divmod(plen, 64)
    for _ in range(full):
        ctx_a.update(ctx_b)
    ctx_a.update(ctx_b[:rem])
    n = plen
    while n:
        ctx_a.update(ctx_b if (n & 1) else pw_bytes)
        n >>= 1
    digest_a = ctx_a.digest()

    ctx_dp = hashlib.sha512()
    for _ in range(plen):
        ctx_dp.update(pw_bytes)
    dp = ctx_dp.digest()
    p_seq = (dp * (full + 1))[:plen]

    ctx_ds = hashlib.sha512()
    for _ in range(16 + digest_a[0]):
        ctx_ds.update(salt_bytes)
    s_seq = ctx_ds.digest()[: len(salt_bytes)]

    cur = digest_a
    for r in range(eff_rounds):
        c = hashlib.sha512()
        c.update(p_seq if (r & 1) else cur)
        if r % 3:
            c.update(s_seq)
        if r % 7:
            c.update(p_seq)
        c.update(cur if (r & 1) else p_seq)
        cur = c.digest()

    encoded = "".join(_b64_crypt(cur[i], cur[j], cur[k], 4) for i, j, k in _SHA512_TRANSPOSE)
    encoded += _b64_crypt(0, 0, cur[63], 2)
    if rounds is not None and eff_rounds != 5000:
        return f"$6$rounds={eff_rounds}${salt_clean}${encoded}"
    return f"$6${salt_clean}${encoded}"


class _FallbackSha512Crypt:
    """Minimal `passlib.hash.sha512_crypt`-compatible shim when `passlib` is absent."""

    def __init__(self, *, rounds: Optional[int] = None, salt: Optional[str] = None) -> None:
        self._rounds = rounds
        self._salt = salt

    def using(self, *, rounds: Optional[int] = None, salt: Optional[str] = None, **_kw) -> _FallbackSha512Crypt:
        return _FallbackSha512Crypt(
            rounds=self._rounds if rounds is None else int(rounds),
            salt=self._salt if salt is None else str(salt),
        )

    def hash(self, secret: str | bytes, *, salt: Optional[str] = None, rounds: Optional[int] = None) -> str:
        eff_salt = salt or self._salt or "".join(secrets.choice(_CRYPT64) for _ in range(16))
        eff_rounds = self._rounds if rounds is None else int(rounds)
        # Note: spx_config's custom_settings._HASH expects implicit 5000-round `$6$salt$checksum`
        emit_rounds = None if eff_rounds in (None, 5000) else eff_rounds
        return pure_sha512_crypt(secret, eff_salt, rounds=emit_rounds)

    @staticmethod
    def verify(secret: str | bytes, hash_value: str) -> bool:
        m = _SHA512_CRYPT_RE.fullmatch(str(hash_value or ""))
        if m is None:
            return False
        explicit_rounds = int(m.group(1)) if m.group(1) is not None else None
        computed = pure_sha512_crypt(secret, m.group(2), rounds=explicit_rounds)
        return hmac.compare_digest(computed, hash_value)


def ensure_passlib_available() -> None:
    """Ensure `from passlib.hash import sha512_crypt` succeeds without touching `spx_config`."""
    try:
        import passlib.hash  # noqa: F401
        return
    except ModuleNotFoundError:
        pass
    pkg = types.ModuleType("passlib")
    pkg.__path__ = []  # type: ignore[attr-defined]
    sub = types.ModuleType("passlib.hash")
    sub.sha512_crypt = _FallbackSha512Crypt()  # type: ignore[attr-defined]
    pkg.hash = sub  # type: ignore[attr-defined]
    sys.modules.setdefault("passlib", pkg)
    sys.modules["passlib.hash"] = sub


def _load_crypt_rn_library():
    candidates: list[Path] = []
    if platform.system() == "Darwin":
        candidates.extend(p for p in _LIBXCRYPT_MACOS_PATHS if p.is_file())
    else:
        for pattern in ("/lib/*-linux-gnu/libcrypt.so.1", "/usr/lib/*-linux-gnu/libcrypt.so.1", "/lib64/libcrypt.so.1"):
            candidates.extend(Path(x) for x in sorted(glob.glob(pattern)))
    for candidate in candidates:
        try:
            lib = ctypes.CDLL(str(candidate), mode=getattr(ctypes, "RTLD_LOCAL", 0))
            lib.crypt_rn.argtypes = (ctypes.c_char_p, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_int)
            lib.crypt_rn.restype = ctypes.c_char_p
            return lib
        except (AttributeError, OSError):
            continue
    return None


def verify_password_against_hash(password: str, expected_hash: str) -> bool:
    """Verify `password` against a `$6$` (SHA-512 crypt) or `$y$` (yescrypt) hash."""
    if not isinstance(password, str) or not password or "\x00" in password:
        return False
    norm_hash = str(expected_hash or "").strip()
    if not norm_hash or norm_hash in {"*", "!"} or not norm_hash.startswith("$") or norm_hash.count("$") < 3:
        raise SpxIntegrationError("密码哈希不是可验密的加盐哈希（可能为锁定占位符 '*' 或格式无效）")

    if _SHA512_CRYPT_RE.fullmatch(norm_hash) is not None:
        return _FallbackSha512Crypt.verify(password, norm_hash)

    lib = _load_crypt_rn_library()
    if lib is not None:
        ws = ctypes.create_string_buffer(128 * 1024)
        out = lib.crypt_rn(password.encode("utf-8"), norm_hash.encode("ascii"), ws, len(ws))
        if out:
            rendered = out.decode("ascii", errors="replace")
            if rendered.startswith("$") and not rendered.startswith("*"):
                return hmac.compare_digest(rendered, norm_hash)

    try:
        import crypt as _stdlib_crypt  # deprecated in 3.11, removed in 3.13
        rendered = _stdlib_crypt.crypt(password, norm_hash)
        if isinstance(rendered, str) and rendered.startswith(norm_hash[:3]):
            return hmac.compare_digest(rendered, norm_hash)
    except (ImportError, OSError, ValueError):
        pass

    raise SpxIntegrationError(f"当前运行环境缺少校验 {norm_hash[:3]}... 密码哈希所需的 libxcrypt/crypt 后端")


def _extract_global_expected_hashes(global_data: Mapping[str, object], family: str) -> dict[str, str]:
    switches = global_data.get("switches")
    if not isinstance(switches, list):
        raise SpxIntegrationError("01-global.yaml 的 switches 必须是 list")
    by_fam = {
        k: v
        for item in switches
        if isinstance(item, Mapping) and len(item) == 1
        for k, v in item.items()
        if isinstance(v, Mapping)
    }
    section_cfg = by_fam.get(family)
    if not isinstance(section_cfg, Mapping):
        raise SpxIntegrationError(f"01-global.yaml 缺少 switches.{family} 配置段")

    sys_cfg = section_cfg.get("system")
    if family == "spx":
        common = global_data.get("common", {}).get("switch", {}).get("system", {})
        sys_cfg = _deep_merge_dict(common, sys_cfg or {})
    aaa = sys_cfg.get("aaa") if isinstance(sys_cfg, Mapping) else None
    users = aaa.get("user") if isinstance(aaa, Mapping) else None
    if not isinstance(users, Mapping):
        raise SpxIntegrationError(f"01-global.yaml 缺少 switches.{family}.system.aaa.user")

    if family in {"eth", "spx"}:
        projected = normalized_eth_users(dict(users))
        if "cumulus" not in projected or "hashed-password" not in projected["cumulus"]:
            raise SpxIntegrationError(f"01-global.yaml 缺少 switches.{family} 的 cumulus hashed-password")
        return {uname: str(uinfo["hashed-password"]) for uname, uinfo in projected.items()}

    admin = users.get("admin")
    if not isinstance(admin, Mapping) or "password" not in admin:
        raise SpxIntegrationError(f"01-global.yaml 缺少 switches.{family}.system.aaa.user.admin.password")
    return {"admin": legacy_yaml_scalar_string(admin["password"], f"{family}.admin.password")}


def _extract_yaml_doc_user_hashes(document: object, family: str, source_label: str) -> dict[str, str]:
    docs = document if isinstance(document, list) else [document]
    found: dict[str, str] = {}
    pw_field = "hashed-password" if family in {"eth", "spx"} else "password"
    for item in docs:
        block = item.get("set") if isinstance(item, Mapping) else None
        sys_cfg = block.get("system") if isinstance(block, Mapping) else None
        aaa = sys_cfg.get("aaa") if isinstance(sys_cfg, Mapping) else None
        users = aaa.get("user") if isinstance(aaa, Mapping) else None
        if not isinstance(users, Mapping):
            continue
        for uname, ucfg in users.items():
            if isinstance(ucfg, Mapping) and pw_field in ucfg:
                found[str(uname)] = legacy_yaml_scalar_string(
                    str(ucfg[pw_field]), f"{source_label}:{uname}.{pw_field}"
                )
    return found


def read_credentials_fd(fd: int) -> dict[str, str]:
    """Read plaintext credential lines from an open descriptor once (never logged)."""
    if type(fd) is not int or fd < 0:
        raise SpxIntegrationError(f"--credentials-fd 必须是非负整数文件描述符：{fd!r}")
    try:
        dup_fd = os.dup(fd)
    except OSError as exc:
        raise SpxIntegrationError(f"无法读取 --credentials-fd={fd}：{exc}") from exc
    with os.fdopen(dup_fd, "r", encoding="utf-8", closefd=True) as stream:
        raw = stream.read(65536)
    entries: dict[str, str] = {}
    lines = [ln.rstrip("\r\n") for ln in raw.splitlines() if ln.strip()]
    if not lines:
        raise SpxIntegrationError("--credentials-fd 内容为空")
    for line in lines:
        if "=" in line:
            k, v = line.split("=", 1)
            key = k.strip().casefold()
            if key in {"eth", "spx", "ib", "nvl", "cumulus", "admin", "default", "*"} and v:
                entries[key] = v
                continue
        entries.setdefault("*", line)
    return entries


def verify_external_yaml_credentials(
    *,
    family: str,
    global_data: Mapping[str, object],
    parsed_documents: Sequence[tuple[str, object]],
    credentials_map: Optional[Mapping[str, str]] = None,
    prompt_fn: Optional[Callable[[str], str]] = None,
    stdin_isatty: Optional[bool] = None,
) -> None:
    """Enforce `R22-4` dual-salt verification without mutating imported YAML bytes."""
    expected_users = _extract_global_expected_hashes(global_data, family)
    mismatches: list[tuple[str, str, str, str]] = []  # (filename, user, global_hash, imported_hash)

    for filename, doc in parsed_documents:
        actual_users = _extract_yaml_doc_user_hashes(doc, family, filename)
        for user, global_hash in expected_users.items():
            if user not in actual_users:
                raise SpxIntegrationError(
                    f"外部导入 {filename} 缺少受管账户 {user!r} 的密码哈希字段"
                )
            imp_hash = actual_users[user]
            if hmac.compare_digest(imp_hash, global_hash):
                continue
            mismatches.append((filename, user, global_hash, imp_hash))

    if not mismatches:
        return

    # Hashes use different salts (or different passwords): verify plaintext against BOTH!
    distinct_by_user: dict[str, set[tuple[str, str]]] = {}
    for _fname, user, g_hash, i_hash in mismatches:
        if g_hash in {"*", "!"} or i_hash in {"*", "!"}:
            raise SpxIntegrationError(
                f"外部导入 {family} 账户 {user!r} 存在锁定占位符 '*'，无法与受管哈希匹配"
            )
        distinct_by_user.setdefault(user, set()).add((g_hash, i_hash))

    is_tty = sys.stdin.isatty() if stdin_isatty is None else bool(stdin_isatty)
    prompter = getpass.getpass if prompt_fn is None else prompt_fn

    for user, hash_pairs in sorted(distinct_by_user.items()):
        candidate_pw: Optional[str] = None
        if credentials_map is not None:
            candidate_pw = (
                credentials_map.get(f"{family}:{user}")
                or credentials_map.get(family)
                or credentials_map.get(user)
                or credentials_map.get("*")
                or credentials_map.get("default")
            )
        elif is_tty:
            candidate_pw = prompter(
                f"[R22-4] 检测到外部 {family.upper()} YAML 账户 {user!r} 与 01-global.yaml 使用不同 salt；"
                f"请输入预期明文密码进行双向核验："
            )
        if not candidate_pw:
            raise SpxIntegrationError(
                f"外部导入 {family} YAML 账户 {user!r} 的密码哈希与 01-global.yaml salt 不同；"
                "非交互模式请通过 --credentials-fd 提供预期密码完成双向验密"
            )
        for g_hash, i_hash in sorted(hash_pairs):
            ok_global = verify_password_against_hash(candidate_pw, g_hash)
            ok_imported = verify_password_against_hash(candidate_pw, i_hash)
            if not (ok_global and ok_imported):
                raise SpxIntegrationError(
                    f"R22-4 双向验密失败（family={family}, user={user!r}）："
                    f"global_match={ok_global}, imported_match={ok_imported}；已拒绝导入且未修改原文件"
                )


@dataclass(frozen=True)
class ExternalDirResolution:
    """Resolved external YAML directory (`<project>/import-configs/<net>/<batch>` or flat dir)."""

    family: str
    root_dir: Path
    selected_dir: Path
    source_name: str
    mode: str  # "batch" | "flat" | "legacy_flat_batch"


def resolve_external_import_dir(
    project_dir: Path,
    family: str,
    *,
    selector: Optional[str] = None,
    configured_dir: Optional[str] = None,
    allow_legacy_flat_fallback: bool = True,
) -> ExternalDirResolution:
    """Resolve per-network `import-configs/{eth,spx,ib,nvl}` with batch/flat/legacy fallback."""
    fam = str(family or "").strip().casefold()
    if fam not in SWITCH_CONFIG_FAMILIES:
        raise SpxIntegrationError(f"不支持的导入网络族：{family!r}")
    project_canon = project_dir.resolve()

    def _pick_from_base(base: Path, *, explicit_batch: Optional[str] = None, mode_prefix: str = "") -> Optional[ExternalDirResolution]:
        if not base.is_dir():
            return None
        entries = sorted(p.name for p in base.iterdir())
        batches = [n for n in entries if BATCH_DIR_RE.fullmatch(n) and (base / n).is_dir() and not (base / n).is_symlink()]
        yamls = [n for n in entries if n.endswith(".yaml") and n != "default.yaml"]
        if explicit_batch:
            cand = base / explicit_batch
            if cand.is_dir() and not cand.is_symlink():
                return ExternalDirResolution(fam, base, cand, explicit_batch, f"{mode_prefix}batch")
            return None
        if batches:
            chosen = batches[-1]
            return ExternalDirResolution(fam, base, base / chosen, chosen, f"{mode_prefix}batch")
        if yamls:
            return ExternalDirResolution(fam, base.parent, base, base.name, f"{mode_prefix}flat")
        return None

    # 1. Explicit CLI selector (empty string `""` means auto-pick latest; non-empty is batch name or path)
    if selector is not None and selector != "":
        clean = selector.strip()
        if BATCH_DIR_RE.fullmatch(clean):
            hit = _pick_from_base(project_canon / "import-configs" / fam, explicit_batch=clean)
            if hit is not None:
                return hit
            if allow_legacy_flat_fallback:
                legacy_hit = _pick_from_base(project_canon / "import-configs", explicit_batch=clean, mode_prefix="legacy_flat_")
                if legacy_hit is not None:
                    return legacy_hit
            raise SpxIntegrationError(f"import-configs 未找到指定批次目录：{clean}（network={fam}）")
        cand_path = Path(clean)
        if not cand_path.is_absolute():
            cand_path = project_canon / cand_path
        hit = _pick_from_base(cand_path)
        if hit is not None:
            return hit
        raise SpxIntegrationError(f"外部导入目录不存在或不包含有效 YAML/批次：{clean}")

    # 2. Configured `yaml-file.dir` or default `import-configs/<family>`
    rel_or_abs = configured_dir or f"import-configs/{fam}"
    target_base = Path(rel_or_abs) if Path(rel_or_abs).is_absolute() else (project_canon / rel_or_abs)
    hit = _pick_from_base(target_base)
    if hit is not None:
        return hit

    # 3. Legacy flat `<project>/import-configs/<YYYYMMDD_HHMMSS>` fallback
    is_default_net_dir = (rel_or_abs == f"import-configs/{fam}")
    if allow_legacy_flat_fallback and is_default_net_dir:
        legacy_hit = _pick_from_base(project_canon / "import-configs", mode_prefix="legacy_flat_")
        if legacy_hit is not None:
            return legacy_hit

    raise SpxIntegrationError(
        f"外部导入目录 {target_base} 下未找到任何 YYYYMMDD_HHMMSS 批次或 <hostname>.yaml"
    )


def _normalize_ipv4_host(cidr_or_ip: str, label: str) -> tuple[str, int]:
    text = str(cidr_or_ip or "").strip()
    try:
        if "/" in text:
            iface = ipaddress.IPv4Interface(text)
            return str(iface.ip), iface.network.prefixlen
        addr = ipaddress.IPv4Address(text)
        return str(addr), 32
    except ValueError as exc:
        raise SpxIntegrationError(f"{label} IPv4 Loopback 地址无效：{cidr_or_ip!r}") from exc


def _extract_candidate_lo_ipv4(set_block: Mapping[str, object], host: str) -> Optional[tuple[str, int]]:
    iface = set_block.get("interface")
    lo = iface.get("lo") if isinstance(iface, Mapping) else None
    ipv4 = lo.get("ipv4") if isinstance(lo, Mapping) else None
    addr_map = ipv4.get("address") if isinstance(ipv4, Mapping) else None
    if not isinstance(addr_map, Mapping) or not addr_map:
        return None
    if len(addr_map) > 1:
        raise SpxIntegrationError(f"{host}: 候选 interface.lo.ipv4.address 存在多个地址，无法唯一替换")
    key = str(next(iter(addr_map)))
    return _normalize_ipv4_host(key, f"{host} candidate interface.lo")


def apply_y22_2_loopback_replacement(
    paired_candidates: Sequence[tuple[str, dict[str, object], Mapping[str, object]]],
) -> tuple[dict[str, dict[str, object]], dict[str, str]]:
    """Apply `Y22-2` single-pass snapshot `lo_ip` replacement across paired `(hostname, doc, csv_row)`.

    Replaces ONLY exact structural paths:
    1. `set.interface.lo.ipv4.address`
    2. `set.router.bgp.router-id` & `set.vrf.<vrf>.router.bgp.router-id`
    3. `set.vrf.<vrf>.router.bgp.neighbor` IPv4 loopback keys (Overlay / IBGP peers)
    4. `set.nve.vxlan.source.address`
    5. `set.vrf.<vrf>.router.bgp.rd` (`<lo_ip>:<vni>` IP prefix, preserving `:<vni>`)
    """
    lo_ip_map: dict[str, str] = {}
    final_lo_owners: dict[str, str] = {}
    desired_lo_cidr_by_host: dict[str, str] = {}

    # Phase 1: build complete frozen `old_ip -> new_ip` snapshot map before mutating any doc.
    for host, doc, csv_row in paired_candidates:
        docs_list = doc if isinstance(doc, list) else [doc]
        if not docs_list or not isinstance(docs_list[0], dict) or not isinstance(docs_list[0].get("set"), dict):
            raise SpxIntegrationError(f"{host}: 候选配置必须是包含 set 映射的 NVUE YAML")
        set_block = docs_list[0]["set"]
        cand_lo = _extract_candidate_lo_ipv4(set_block, host)
        raw_csv_lo = str(csv_row.get("lo_ip") or "").strip()
        has_csv_lo = bool(raw_csv_lo and raw_csv_lo.casefold() not in {"na", "n/a", "-"})

        if has_csv_lo:
            new_ip, new_plen = _normalize_ipv4_host(raw_csv_lo, f"{host} CSV lo_ip")
            eff_plen = new_plen if "/" in raw_csv_lo else (cand_lo[1] if cand_lo else 32)
            desired_lo_cidr_by_host[host] = f"{new_ip}/{eff_plen}"
            final_ip = new_ip
            if cand_lo is not None and cand_lo[0] != new_ip:
                old_ip = cand_lo[0]
                if old_ip in lo_ip_map and lo_ip_map[old_ip] != new_ip:
                    raise SpxIntegrationError(
                        f"Loopback 旧地址冲突：{old_ip} 同时映射到 {lo_ip_map[old_ip]} 与 {new_ip}"
                    )
                lo_ip_map[old_ip] = new_ip
        elif cand_lo is not None:
            final_ip = cand_lo[0]
        else:
            final_ip = ""

        if final_ip:
            prev_owner = final_lo_owners.get(final_ip)
            if prev_owner is not None and prev_owner != host:
                raise SpxIntegrationError(
                    f"Loopback 最终地址重复：{final_ip} 同时归属 {prev_owner} 与 {host}"
                )
            final_lo_owners[final_ip] = host

    # Phase 2: apply frozen `lo_ip_map` in a single non-chaining pass across all paired docs.
    updated_by_host: dict[str, dict[str, object]] = {}
    for host, orig_doc, _csv_row in paired_candidates:
        cloned = copy.deepcopy(orig_doc)
        set_block = cloned[0]["set"] if isinstance(cloned, list) else cloned["set"]

        # 1) interface.lo.ipv4.address
        if host in desired_lo_cidr_by_host:
            iface = set_block.setdefault("interface", {})
            lo_block = iface.setdefault("lo", {"type": "loopback"})
            lo_block.setdefault("type", "loopback")
            ipv4_block = lo_block.setdefault("ipv4", {})
            ipv4_block["address"] = {desired_lo_cidr_by_host[host]: {}}

        if lo_ip_map:
            # 2a) top-level router.bgp.router-id
            router = set_block.get("router")
            r_bgp = router.get("bgp") if isinstance(router, dict) else None
            if isinstance(r_bgp, dict) and isinstance(r_bgp.get("router-id"), str):
                rid = r_bgp["router-id"].strip()
                if rid in lo_ip_map:
                    r_bgp["router-id"] = lo_ip_map[rid]

            # 2b, 3, 5) per-VRF router-id, Overlay neighbor keys, and Tenant RD `<lo_ip>:<vni>`
            vrfs = set_block.get("vrf")
            if isinstance(vrfs, dict):
                for _vrf_name, vrf_cfg in vrfs.items():
                    if not isinstance(vrf_cfg, dict):
                        continue
                    v_router = vrf_cfg.get("router")
                    v_bgp = v_router.get("bgp") if isinstance(v_router, dict) else None
                    if not isinstance(v_bgp, dict):
                        continue
                    if isinstance(v_bgp.get("router-id"), str):
                        v_rid = v_bgp["router-id"].strip()
                        if v_rid in lo_ip_map:
                            v_bgp["router-id"] = lo_ip_map[v_rid]
                    neighbors = v_bgp.get("neighbor")
                    if isinstance(neighbors, dict) and neighbors:
                        rebuilt_nbrs: dict[str, object] = {}
                        for nbr_key, nbr_val in neighbors.items():
                            key_str = str(nbr_key).strip()
                            new_key = lo_ip_map.get(key_str, str(nbr_key))
                            if new_key in rebuilt_nbrs:
                                raise SpxIntegrationError(
                                    f"{host}: Overlay BGP 邻居键替换后发生冲突：{new_key}"
                                )
                            rebuilt_nbrs[new_key] = nbr_val
                        v_bgp["neighbor"] = rebuilt_nbrs
                    rd_val = v_bgp.get("rd")
                    if isinstance(rd_val, str) and ":" in rd_val:
                        rd_ip, rd_suffix = rd_val.split(":", 1)
                        rd_ip_clean = rd_ip.strip()
                        if rd_ip_clean in lo_ip_map:
                            v_bgp["rd"] = f"{lo_ip_map[rd_ip_clean]}:{rd_suffix}"

            # 4) VTEP source IP (`nve.vxlan.source.address`)
            nve = set_block.get("nve")
            vxlan = nve.get("vxlan") if isinstance(nve, dict) else None
            src = vxlan.get("source") if isinstance(vxlan, dict) else None
            if isinstance(src, dict) and isinstance(src.get("address"), str):
                vtep_ip = src["address"].strip()
                if vtep_ip in lo_ip_map:
                    src["address"] = lo_ip_map[vtep_ip]

        updated_by_host[host] = cloned
    return updated_by_host, lo_ip_map


def _deep_merge_dict(base: Mapping[str, object], override: Mapping[str, object]) -> dict[str, object]:
    merged: dict[str, object] = copy.deepcopy(dict(base))
    for k, v in override.items():
        if isinstance(merged.get(k), dict) and isinstance(v, Mapping):
            merged[k] = _deep_merge_dict(merged[k], v)  # type: ignore[arg-type]
        else:
            merged[k] = copy.deepcopy(v)
    return merged


def _remove_unsupported_docker_state(sys_target, cumulus_version):
    # Cumulus >= 5.17 removes system.docker.state (BUG-07)
    ver_nums = tuple(int(x) for x in re.findall(r"\d+", str(cumulus_version or "")))
    if len(ver_nums) >= 2 and ver_nums[:2] >= (5, 17) and isinstance(sys_target.get("docker"), dict):
        sys_target["docker"].pop("state", None)
        if not sys_target["docker"]:
            sys_target.pop("docker", None)


def merge_cumulus_managed_base(
    document: object,
    *,
    hostname: str,
    family: str,
    global_data: Mapping[str, object],
    csv_row: Mapping[str, object],
    cumulus_version: Optional[str] = None,
) -> list[dict[str, object]]:
    """Merge authoritative `01-global.yaml` system fields and CSV `eth0`/`eth1` into candidate YAML."""
    docs = copy.deepcopy(document if isinstance(document, list) else [document])
    if not docs or not isinstance(docs[0], dict) or not isinstance(docs[0].get("set"), dict):
        raise SpxIntegrationError(f"{hostname}: 候选配置缺少顶层 - set 映射")
    set_block: dict[str, object] = docs[0]["set"]

    common_sys = (
        global_data.get("common", {}).get("switch", {}).get("system", {})  # type: ignore[union-attr]
        if isinstance(global_data.get("common"), Mapping)
        else {}
    )
    switches = global_data.get("switches", [])
    by_fam = {
        k: v
        for item in (switches if isinstance(switches, list) else ())
        if isinstance(item, Mapping) and len(item) == 1
        for k, v in item.items()
        if isinstance(v, Mapping)
    }
    eth_sys = by_fam.get("eth", {}).get("system", {}) if isinstance(by_fam.get("eth"), Mapping) else {}
    fam_sys = by_fam.get(family, {}).get("system", {}) if isinstance(by_fam.get(family), Mapping) else {}
    eff_global_sys = _deep_merge_dict(common_sys if isinstance(common_sys, Mapping) else {}, eth_sys if isinstance(eth_sys, Mapping) else {})
    if family != "eth" and isinstance(fam_sys, Mapping):
        eff_global_sys = _deep_merge_dict(eff_global_sys, fam_sys)

    sys_target = set_block.setdefault("system", {})
    if not isinstance(sys_target, dict):
        raise SpxIntegrationError(f"{hostname}: set.system 必须是 mapping")
    sys_target["hostname"] = hostname

    # AAA users: preserve candidate's class/role definitions while replacing managed user hashes.
    if isinstance(eff_global_sys.get("aaa"), Mapping) and isinstance(eff_global_sys["aaa"].get("user"), Mapping):  # type: ignore[index]
        aaa_target = sys_target.setdefault("aaa", {})
        if isinstance(aaa_target, dict):
            aaa_target["user"] = normalized_eth_users(dict(eff_global_sys["aaa"]["user"]))  # type: ignore[index]

    # DNS
    if isinstance(eff_global_sys.get("dns"), Mapping):
        dns_src = dict(eff_global_sys["dns"])  # type: ignore[arg-type]
        vrf = dns_src.pop("vrf", None) or "mgmt"
        servers = dns_src.get("server", [])
        if isinstance(servers, list):
            dns_src["server"] = {str(h): {"vrf": vrf} for h in servers}
        elif isinstance(servers, Mapping):
            dns_src["server"] = {str(h): {**(dict(opts) if isinstance(opts, Mapping) else {}), "vrf": vrf} for h, opts in servers.items()}
        sys_target["dns"] = dns_src

    # NTP
    if isinstance(eff_global_sys.get("ntp"), Mapping) and "server" in eff_global_sys["ntp"]:  # type: ignore[operator]
        ntp_src = dict(eff_global_sys["ntp"])  # type: ignore[arg-type]
        raw_servers = ntp_src["server"]
        if isinstance(raw_servers, Mapping):
            raw_servers = [{h: opts} for h, opts in raw_servers.items()]
        sys_target["ntp"] = {
            **ntp_src,
            "server": nvue_server_mapping(parse_ntp_servers(raw_servers)),
            "vrf": ntp_src.get("vrf") or "mgmt",
        }

    # Timezone & config.auto-save (deep-merged so system.config.snippet is preserved!)
    if isinstance(eff_global_sys.get("date-time"), Mapping):
        sys_target["date-time"] = copy.deepcopy(dict(eff_global_sys["date-time"]))  # type: ignore[arg-type]
    if isinstance(eff_global_sys.get("config"), Mapping):
        existing_cfg = sys_target.get("config")
        sys_target["config"] = _deep_merge_dict(
            existing_cfg if isinstance(existing_cfg, Mapping) else {},
            eff_global_sys["config"],  # type: ignore[arg-type]
        )

    _remove_unsupported_docker_state(sys_target, cumulus_version)

    # CSV eth0 / eth1 authoritative management interfaces
    iface_target = set_block.setdefault("interface", {})
    if not isinstance(iface_target, dict):
        raise SpxIntegrationError(f"{hostname}: set.interface 必须是 mapping")

    def _build_mgmt_iface(ip_val: str, pfx_val: str, gw_val: str) -> Optional[dict[str, object]]:
        ip_clean = str(ip_val or "").strip()
        pfx_clean = str(pfx_val or "").strip()
        if not ip_clean or ip_clean.casefold() in {"na", "n/a", "-"}:
            return None
        cidr = ip_clean if "/" in ip_clean else f"{ip_clean}/{pfx_clean}"
        ipv4_cfg: dict[str, object] = {"address": {cidr: {}}}
        gw_clean = str(gw_val or "").strip()
        if gw_clean and gw_clean.casefold() not in {"na", "n/a", "-"}:
            ipv4_cfg["gateway"] = {gw_clean: {}}
        return {"ipv4": ipv4_cfg, "type": "eth", "vrf": "mgmt"}

    eth0_cidr = str(csv_row.get("eth0_ip_cidr") or "").strip()
    eth0_ip = eth0_cidr if eth0_cidr else str(csv_row.get("eth0_ip") or "")
    eth0_pfx = "" if "/" in eth0_ip else str(csv_row.get("eth0_netmask") or csv_row.get("netmask") or "")
    eth0_cfg = _build_mgmt_iface(eth0_ip, eth0_pfx, str(csv_row.get("eth0_gw") or ""))
    if eth0_cfg is not None:
        iface_target["eth0"] = eth0_cfg

    eth1_cidr = str(csv_row.get("eth1_ip_cidr") or "").strip()
    eth1_ip = eth1_cidr if eth1_cidr else str(csv_row.get("eth1_ip") or "")
    eth1_pfx = "" if "/" in eth1_ip else str(csv_row.get("eth1_netmask") or "")
    eth1_cfg = _build_mgmt_iface(eth1_ip, eth1_pfx, str(csv_row.get("eth1_gw") or ""))
    if eth1_cfg is not None:
        iface_target["eth1"] = eth1_cfg

    return docs


def _safe_copy_project_input(project_dir: Path, rel_path: str, dest: Path) -> tuple[Path, str]:
    project_canon = project_dir.resolve(strict=True)
    src = (project_dir / rel_path)
    if not os.path.lexists(src):
        raise SpxIntegrationError(f"Fabric Studio 输入文件不存在：{src}")
    resolved = src.resolve(strict=True)
    try:
        resolved.relative_to(project_canon)
    except ValueError as exc:
        raise SpxIntegrationError(f"Fabric Studio 输入文件越出项目目录：{rel_path}") from exc
    st = resolved.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_size <= 0 or st.st_size > 32 * 1024 * 1024:
        raise SpxIntegrationError(f"Fabric Studio 输入文件必须是非空普通文件（<=32MiB）：{rel_path}")
    payload = resolved.read_bytes()
    sha = hashlib.sha256(payload).hexdigest()
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(payload)
    os.chmod(dest, 0o600)
    return resolved, sha


def generate_fabricstudio_candidates(
    *,
    project_dir: Path,
    family: str,
    yaml_file_policy: Mapping[str, object],
    global_data: Mapping[str, object],
    expected_devices: Mapping[str, Mapping[str, object]],
    aliases: Optional[device_identity.DeviceAliasSnapshot] = None,
    target_version: Optional[str] = None,
    mini_by_host: Optional[Mapping[str, object]] = None,
) -> dict[str, bytes]:
    """Run unmodified `spx_config` inside an isolated `TemporaryDirectory` and merge base fields."""
    fam = str(family or "").strip().casefold()
    if fam not in {"eth", "spx"}:
        raise SpxIntegrationError(f"Fabric Studio 仅支持 eth 与 spx 网络（收到 {family!r}）")
    if not expected_devices:
        raise SpxIntegrationError(f"CSV 中没有需要由 Fabric Studio 生成的 {fam} 设备")

    ensure_passlib_available()
    input_rel = str(
        yaml_file_policy.get("input")
        or ("fabricstudio/eth-inventory.xlsx" if fam == "eth" else "fabricstudio/spx.yaml")
    )
    pinned_inputs: list[tuple[Path, str]] = []
    raw_candidates_by_gen_name: dict[str, object] = {}

    with tempfile.TemporaryDirectory(prefix=f"fabricstudio-{fam}-") as tmp_root_str:
        tmp_root = Path(tmp_root_str)
        if fam == "spx":
            from spx_config.generator import generate as spx_generate
            from spx_config.target import SUPPORTED_CUMULUS_VERSIONS
            from spx_config.yaml_input import read_input as spx_read_input

            staged_in = tmp_root / "inputs" / Path(input_rel).name
            pinned_inputs.append(_safe_copy_project_input(project_dir, input_rel, staged_in))
            if staged_in.suffix.lower() in {".yaml", ".yml"} and target_version:
                doc = yaml.safe_load(staged_in.read_text(encoding="utf-8"))
                if isinstance(doc, dict) and isinstance(doc.get("fabric"), dict):
                    fab = doc["fabric"]
                    if "cumulus_version" in fab and str(fab["cumulus_version"]).strip() != target_version:
                        raise SpxIntegrationError(
                            f"{input_rel} 声明的 cumulus_version={fab['cumulus_version']!r} "
                            f"与 01-global.yaml version={target_version!r} 不一致"
                        )
                    if "cumulus_version" not in fab and target_version in SUPPORTED_CUMULUS_VERSIONS:
                        fab["cumulus_version"] = target_version
                        if target_version == "5.19.0" and "ra_version" not in fab:
                            fab["ra_version"] = "2.4"
                        staged_in.write_text(yaml.safe_dump(doc, sort_keys=False, allow_unicode=True), encoding="utf-8")
            spec = spx_read_input(staged_in)
            if target_version and target_version in SUPPORTED_CUMULUS_VERSIONS and spec.cumulus_version != target_version:
                spec = dc_replace(spec, cumulus_version=target_version)
            planes_cfg = yaml_file_policy.get("planes")
            planes_arg = list(planes_cfg) if planes_cfg else None
            out_dir = tmp_root / "spx_out"
            spx_generate(spec, out_dir, planes=planes_arg, workers=1)
            for ypath in sorted((out_dir / "configs").glob("*.yaml")):
                raw_candidates_by_gen_name[ypath.stem] = yaml.safe_load(ypath.read_text(encoding="utf-8"))
        else:
            from spx_config.site_network.design import write_workbook as site_write_workbook
            from spx_config.site_network.engine import compile_site
            from spx_config.site_network.inputs import check_workbook, prepare_settings
            from spx_config.site_network.model import Report, Site, ValidationFailure
            from spx_config.site_network.render import render_site

            site_name = str(yaml_file_policy.get("site") or project_dir.name)
            site_root = tmp_root / "site_job"
            (site_root / "input").mkdir(parents=True, exist_ok=True)
            staged_main = tmp_root / "raw_in" / Path(input_rel).name
            pinned_inputs.append(_safe_copy_project_input(project_dir, input_rel, staged_main))

            cluster_text = ""
            if yaml_file_policy.get("cluster_config"):
                c_rel = str(yaml_file_policy["cluster_config"])
                staged_c = tmp_root / "raw_in" / "cluster.yaml"
                pinned_inputs.append(_safe_copy_project_input(project_dir, c_rel, staged_c))
                cluster_text = staged_c.read_text(encoding="utf-8")

            contract_text = ""
            if yaml_file_policy.get("group_contract"):
                g_rel = str(yaml_file_policy["group_contract"])
                staged_g = tmp_root / "raw_in" / "inventory.ini"
                pinned_inputs.append(_safe_copy_project_input(project_dir, g_rel, staged_g))
                contract_text = staged_g.read_text(encoding="utf-8")

            for fname, fbytes in prepare_settings(site_name, contract_text, cluster_text).items():
                (site_root / "input" / fname).write_bytes(fbytes)

            wb_dest = site_root / "input" / "Inventory Input.xlsx"
            if staged_main.suffix.lower() == ".json":
                site_write_workbook(json.loads(staged_main.read_text(encoding="utf-8")), wb_dest)
            elif staged_main.suffix.lower() == ".xlsx":
                shutil.copy2(staged_main, wb_dest)
            else:
                raise SpxIntegrationError(f"ETH Fabric Studio 输入须为 .xlsx 或 .json：{input_rel}")

            check_workbook(wb_dest)
            site = Site(site_root, site_name)
            report = Report(site.name)
            try:
                compiled = compile_site(site, report)
                render_site(compiled, site_root / "result")
            except ValidationFailure as exc:
                details = "; ".join(f"{i.get('device')}:{i.get('code')}:{i.get('message')}" for i in report.issues[:6])
                raise SpxIntegrationError(f"ETH Fabric Studio 站点编译校验失败：{details}") from exc
            for ypath in sorted((site_root / "result" / "nvue").glob("*.yaml")):
                raw_candidates_by_gen_name[ypath.stem] = yaml.safe_load(ypath.read_text(encoding="utf-8"))

    # Verify original project inputs were 100% untouched.
    for orig_path, orig_sha in pinned_inputs:
        if hashlib.sha256(orig_path.read_bytes()).hexdigest() != orig_sha:
            raise SpxIntegrationError(f"Fabric Studio 输入文件在生成期间发生改变：{orig_path}")

    # Align generator hostnames -> canonical CSV hostnames via 04-device-aliases.csv (3rd col)
    csv_hosts_by_key = {str(d["hostname"]).casefold(): d for d in expected_devices.values()}
    csv_host_list = [str(d["hostname"]) for d in expected_devices.values()]
    paired_by_csv_host: dict[str, tuple[str, dict[str, object], Mapping[str, object]]] = {}
    for gen_name, cand_doc in sorted(raw_candidates_by_gen_name.items()):
        resolved_host = device_identity.resolve_generator_name(gen_name, csv_host_list, aliases)
        if resolved_host is None:
            raise SpxIntegrationError(
                f"Fabric Studio 生成的设备 {gen_name!r} 未能在 02-devices_config.csv "
                f"或 04-device-aliases.csv (Generator Name) 中匹配到目标 {fam} 交换机"
            )
        hkey = resolved_host.casefold()
        if hkey in paired_by_csv_host:
            prev_gen = paired_by_csv_host[hkey][0]
            raise SpxIntegrationError(
                f"多个生成器设备同时映射到同一 CSV 交换机 {resolved_host!r}：{prev_gen!r}, {gen_name!r}"
            )
        paired_by_csv_host[hkey] = (gen_name, cand_doc, csv_hosts_by_key[hkey])  # type: ignore[arg-type]

    missing_hosts = [d["hostname"] for k, d in sorted(csv_hosts_by_key.items()) if k not in paired_by_csv_host]
    if missing_hosts:
        raise SpxIntegrationError(
            f"Fabric Studio 生成结果缺少以下 CSV {fam} 设备：{', '.join(str(x) for x in missing_hosts)}"
        )

    paired_seq = [
        (str(row["hostname"]), doc, row)
        for _gen_name, doc, row in paired_by_csv_host.values()
    ]
    lo_remapped, _lo_map = apply_y22_2_loopback_replacement(paired_seq)

    rendered_bytes: dict[str, bytes] = {}
    for host, _orig_doc, row in paired_seq:
        if mini_by_host and host in mini_by_host:
            from tools.ntpb_eth_merge import merge_device_management
            # Generator names have already been resolved to the unique CSV identity.
            candidate = copy.deepcopy(lo_remapped[host])
            base = candidate[0] if isinstance(candidate, list) else candidate
            system = base["set"].setdefault("system", {})
            system["hostname"] = host
            _remove_unsupported_docker_state(system, target_version)
            merged_doc = merge_device_management(candidate, mini_by_host[host])
        else:
            merged_doc = merge_cumulus_managed_base(
                lo_remapped[host],
                hostname=host,
                family=fam,
                global_data=global_data,
                csv_row=row,
                cumulus_version=target_version,
            )
        text = yaml.safe_dump(
            merged_doc, sort_keys=False, allow_unicode=True, default_flow_style=False, width=120,
        )
        rendered_bytes[f"{host}.yaml"] = text.encode("utf-8")
    return rendered_bytes


def render_index_html_text(template_text: str, fabricstudio_web_url: Optional[str]) -> str:
    """Render `index.html` with `common.mgmt.http.fabricstudio_web_url` card enabled or hidden."""
    validated_url: Optional[str] = None
    if fabricstudio_web_url is not None and str(fabricstudio_web_url).strip():
        validated_url = normalize_fabricstudio_web_url(
            {"common": {"mgmt": {"http": {"fabricstudio_web_url": fabricstudio_web_url}}}}
        )
    pattern = re.compile(
        r'<a\s+class="card"\s+id="fabricstudio-web-card"[^>]*>',
        flags=re.IGNORECASE,
    )
    if validated_url:
        escaped = html.escape(validated_url, quote=True)
        replacement = (
            f'<a class="card" id="fabricstudio-web-card" '
            f'data-fabricstudio-url="{escaped}" href="{escaped}" '
            f'target="_blank" rel="noopener noreferrer">'
        )
    else:
        replacement = (
            '<a class="card" id="fabricstudio-web-card" '
            'href="#" target="_blank" rel="noopener noreferrer" hidden>'
        )
    updated, count = pattern.subn(replacement, template_text, count=1)
    if count != 1:
        raise SpxIntegrationError("index.html 缺少 id=\"fabricstudio-web-card\" 入口占位节点")
    return updated


def normalize_global_yaml_file_policies(global_data: Mapping[str, object]) -> dict[str, dict[str, object]]:
    """Normalize `switches.<fam>.yaml-file`, tolerating inherited default `source: built-in` on schema 1."""
    doc = dict(global_data)
    if doc.get("schema_version", 1) == 1 and isinstance(doc.get("switches"), list):
        cleaned_switches = []
        for entry in doc["switches"]:
            if isinstance(entry, dict) and len(entry) == 1:
                fam, cfg = next(iter(entry.items()))
                if isinstance(cfg, dict) and cfg.get("yaml-file") == {"source": "built-in"}:
                    cfg_copy = dict(cfg)
                    cfg_copy.pop("yaml-file", None)
                    cleaned_switches.append({fam: cfg_copy})
                    continue
            cleaned_switches.append(entry)
        doc["switches"] = cleaned_switches
    return copy.deepcopy(normalize_switch_yaml_file_policy(doc))  # type: ignore[return-value]


def resolve_effective_yaml_file_policies(
    global_data: Mapping[str, object],
    *,
    cli_import_configs: Optional[str] = None,
    cli_import_network: Optional[str] = None,
) -> dict[str, dict[str, object]]:
    """Return effective per-family `yaml-file` policy with optional one-shot CLI override."""
    policies = normalize_global_yaml_file_policies(global_data)
    if cli_import_network is not None and cli_import_configs is None:
        raise SpxIntegrationError("--import-network 必须与 --import-configs 同时使用")
    if cli_import_configs is not None:
        target_net = str(cli_import_network or "eth").strip().casefold()
        if target_net not in SWITCH_CONFIG_FAMILIES:
            raise SpxIntegrationError(f"--import-network 取值无效：{cli_import_network!r}")
        policies[target_net] = {
            "family": target_net,
            "presence": "cli_override",
            "source": "external",
            "dir": cli_import_configs if cli_import_configs else f"import-configs/{target_net}",
            "cli_selector": cli_import_configs,
            "input": None,
            "site": None,
            "cluster_config": None,
            "group_contract": None,
            "planes": None,
        }
    return policies  # type: ignore[return-value]
