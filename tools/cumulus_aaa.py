"""Cumulus AAA field decoding shared by the full and minimum YAML readers."""
import re

import yaml


_SAFE_AAA_USERNAME_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
_SAFE_LOADER = yaml.CSafeLoader if getattr(yaml, "__with_libyaml__", False) else yaml.SafeLoader


def legacy_yaml_scalar_string(value, field):
    """Return the string represented by a legacy template scalar.

    Existing project files may wrap password values in an extra YAML quote
    pair because older templates emitted them verbatim.  Decode only that
    explicit wrapper; ordinary strings are preserved exactly and are quoted
    safely by ``_yaml_string`` at render time.
    """
    if not isinstance(value, str):
        raise ValueError(f"AAA {field} 必须是字符串")
    text = value.strip()
    if not text:
        raise ValueError(f"AAA {field} 不能为空")
    if len(text) >= 2 and text[0] in {"'", '"'} and text[-1] == text[0]:
        try:
            decoded = yaml.load(text, Loader=_SAFE_LOADER)
        except (yaml.YAMLError, RecursionError) as exc:
            raise ValueError(f"AAA {field} 引号格式无效") from exc
        if not isinstance(decoded, str):
            raise ValueError(f"AAA {field} 必须解析为字符串")
        return decoded
    return text


def extra_aaa_users(global_vars):
    """Validate and normalize non-cumulus AAA users for Jinja templates.

    Usernames are deliberately limited to portable Linux/NVUE account names.
    This both catches configuration mistakes early and prevents a mapping key
    from injecting additional YAML nodes into a generated switch config.
    """
    try:
        users = global_vars["system"]["aaa"]["user"]
    except (KeyError, TypeError):
        return []
    if not isinstance(users, dict):
        raise ValueError("AAA user 必须是 mapping")

    normalized = []
    for username in sorted(users, key=lambda item: str(item)):
        if username == "cumulus":
            continue
        if (not isinstance(username, str)
                or not _SAFE_AAA_USERNAME_RE.fullmatch(username)):
            raise ValueError(
                f"AAA username 不安全或不受支持: {username!r}; "
                "仅允许小写字母、数字、下划线和连字符，最长 32 字符"
            )
        account = users[username]
        if not isinstance(account, dict):
            raise ValueError(f"AAA user {username!r} 配置必须是 mapping")
        if "hashed-password" not in account or "role" not in account:
            raise ValueError(
                f"AAA user {username!r} 必须同时配置 hashed-password 和 role"
            )
        full_name = account.get("full-name")
        if full_name is not None and not isinstance(full_name, str):
            raise ValueError(f"AAA user {username!r} full-name 必须是字符串")
        normalized.append({
            "username": username,
            "full_name": full_name,
            "hashed_password": legacy_yaml_scalar_string(
                account["hashed-password"], f"user {username!r} hashed-password"
            ),
            "role": legacy_yaml_scalar_string(
                account["role"], f"user {username!r} role"
            ),
        })
    return normalized


def normalized_eth_users(users):
    """Return NVUE account fields without mutating source/default dictionaries."""
    extras = extra_aaa_users({"system": {"aaa": {"user": users}}})
    projected = {}
    if "cumulus" in users:
        account = users["cumulus"]
        if not isinstance(account, dict):
            raise ValueError("AAA user 'cumulus' 配置必须是 mapping")
        account = dict(account)
        if "hashed-password" in account:
            account["hashed-password"] = legacy_yaml_scalar_string(account["hashed-password"], "user 'cumulus' hashed-password")
        projected["cumulus"] = account
    for extra in extras:
        account = {}
        if extra["full_name"] is not None:
            account["full-name"] = extra["full_name"]
        account.update({"hashed-password": extra["hashed_password"], "role": extra["role"]})
        projected[extra["username"]] = account
    return projected
