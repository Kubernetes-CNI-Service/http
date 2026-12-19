"""Normalize optional login credentials and command additions at the input boundary."""
import re
import shlex

from passlib.hash import sha512_crypt


LOGIN_KEYS = {'login_enabled', 'login_username', 'login_password_hash'}
COMMAND_KEYS = {'common_nv_set_enabled', 'common_nv_set'}
_HASH = re.compile(r'\$6\$(?:rounds=[1-9][0-9]{3,8}\$)?[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{86}')


def command_lines(value, location):
    if not isinstance(value, list) or len(value) > 256 or any(not isinstance(v, str) for v in value):
        raise ValueError(location + ' 必须为最多 256 行 nv set 命令的列表')
    if sum(len(v.encode('utf-8')) for v in value) > 65536:
        raise ValueError(location + ' 命令总长度不能超过 64 KiB')
    result = []
    for number, line in enumerate(value, 1):
        where = location + ' 第 ' + str(number) + ' 行'
        if len(line) > 4096 or any(ord(c) < 32 or ord(c) == 127 for c in line):
            raise ValueError(where + ' 必须为不超过 4096 字符的单行命令')
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        try:
            tokens = shlex.split(line)
        except ValueError:
            raise ValueError(where + ' 引号不匹配') from None
        if len(tokens) < 4 or tokens[:2] != ['nv', 'set'] or any(
                t in {';', '&&', '||', '|', '>', '>>', '<', '&'} for t in tokens):
            raise ValueError(where + ' 只允许单条 nv set 命令，不支持 Shell 操作符或 apply')
        if tokens[2:5] == ['system', 'aaa', 'user'] and 'password' in tokens[6:]:
            raise ValueError(where + ' 用户密码请通过 login_password 或 login_password_hash 设置')
        result.append(shlex.join(tokens))
    return result


def normalize_settings(values, location):
    if not isinstance(values, dict):
        raise ValueError(location + ' 必须为参数映射')
    result = dict(values)
    if 'login_password' in result:
        password = result.pop('login_password')
        if 'login_password_hash' in result:
            raise ValueError(location + ' 不能同时填写 login_password 与 login_password_hash')
        if not isinstance(password, str) or not 6 <= len(password) <= 256 or any(
                ord(c) < 32 or ord(c) == 127 for c in password):
            raise ValueError(location + '.login_password 必须为 6–256 个字符，不能包含控制字符')
        # Match mkpasswd -m SHA-512: 5000 rounds, encoded as $6$salt$checksum.
        result['login_password_hash'] = sha512_crypt.using(rounds=5000).hash(password)
    if 'login_password_hash' in result:
        result.setdefault('login_enabled', True)
    if 'common_nv_set' in result:
        result['common_nv_set'] = command_lines(result['common_nv_set'], location + '.common_nv_set')
    return result


def validate_settings(values, location):
    for key in ('login_enabled', 'common_nv_set_enabled'):
        if key in values and type(values[key]) is not bool:
            raise ValueError(location + '.' + key + ' 必须为 true/false')
    if 'login_username' in values and (not isinstance(values['login_username'], str) or
            not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_$-]{0,31}', values['login_username'])):
        raise ValueError(location + '.login_username 必须为合法的 1–32 字符本地用户名')
    if 'login_password_hash' in values and (not isinstance(values['login_password_hash'], str) or
            not _HASH.fullmatch(values['login_password_hash'])):
        raise ValueError(location + '.login_password_hash 必须为 SHA512-crypt 哈希（$6$）')
    if 'common_nv_set' in values:
        command_lines(values['common_nv_set'], location + '.common_nv_set')


def validate_effective_login(values, location):
    if values.get('login_enabled', False) and not values.get('login_password_hash'):
        raise ValueError(location + ' 已启用登录密码配置，但未设置 login_password 或 login_password_hash')


def enabled_commands(parameters):
    return parameters.get('common_nv_set', []) if parameters.get('common_nv_set_enabled', False) else []
