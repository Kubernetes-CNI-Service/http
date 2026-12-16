"""HTTP response protocol for IMG. Callers supply preflight, GET and private staging."""
from contextlib import closing
import hashlib
import http.client
import re
import ssl
import time
from urllib.parse import urljoin, urlsplit


def _tls_host(url, allowed):
    try:
        parsed = urlsplit(url)
        valid = (isinstance(url, str) and not re.search(r"[\x00-\x20\x7f\\]", url)
                 and parsed.scheme == "https" and parsed.hostname in allowed and parsed.port in {443, None}
                 and parsed.username is None and parsed.password is None and not parsed.fragment)
    except (TypeError, ValueError):
        valid = False
    if not valid:
        raise ValueError("来源必须是许可主机的 HTTPS 地址（不显示 query）")
    return parsed.hostname


def transfer(url, allowed_hosts, *, size_limit, expected_size=None, minimum_rate, redirects,
             response, dns_probe, https_probe, enough_space, sink,
             context_factory=ssl.create_default_context, sleep=time.sleep, clock=time.monotonic):
    """Return (bytes, sha256) only after a complete bounded GET; never publish here."""
    if (type(size_limit) is not int or size_limit < 1 or not minimum_rate > 0
            or type(redirects) is not int or not 0 <= redirects <= 10
            or (expected_size is not None and (type(expected_size) is not int or not 0 < expected_size <= size_limit))):
        raise ValueError("下载大小、吞吐或跳转限制无效")
    allowed = {s.lower() for s in allowed_hosts}
    host = _tls_host(url, allowed)
    ctx = context_factory()
    if not ctx.check_hostname or ctx.verify_mode != ssl.CERT_REQUIRED:
        raise ValueError("必须验证 HTTPS 主机与证书")
    length_budget = expected_size or size_limit
    deadline = clock() + 5 + length_budget / minimum_rate
    try:
        dns_ok = dns_probe()
        tls_ok = https_probe(host, ctx)
        if not dns_ok or not tls_ok or not enough_space(length_budget):
            raise ValueError("连通性或可用空间预检未通过；未写入")
        hops = retries = 0
        def retry_before_body():
            nonlocal retries
            remain = deadline - clock()
            if remain <= 0:
                raise ValueError("下载超过时限")
            if retries >= 2:
                raise ValueError("首字节前连接失败") from None
            retries += 1
            sleep(min(2**(retries-1), remain))
        while True:
            remaining = deadline - clock()
            if remaining <= 0:
                raise ValueError("下载超过时限")
            try:
                doc = response(url, ctx, remaining)
            except ssl.SSLError:
                raise ValueError("TLS 验证或握手失败") from None
            except (TimeoutError, ConnectionError, http.client.RemoteDisconnected):
                retry_before_body()
                continue
            with closing(doc):
                if doc.status in {301, 302, 303, 307, 308}:
                    locations = doc.headers.get_all("Location") or []
                    if len(locations) != 1 or not locations[0] or hops >= redirects:
                        raise ValueError("重定向无效或超过上限")
                    url = urljoin(url, locations[0])
                    _tls_host(url, allowed)
                    hops += 1
                    continue
                if doc.status in {401, 403, 451}:
                    raise ValueError("需登录或许可，请使用 --import")
                if doc.status != 200:
                    raise ValueError("上游未返回完整制品")
                lengths = doc.headers.get_all("Content-Length") or []
                encoding = doc.headers.get_all("Transfer-Encoding") or []
                if len(lengths) > 1 or (encoding and (lengths or [s.lower() for s in encoding] != ["chunked"])):
                    raise ValueError("响应长度或分块编码不明确")
                declared = None
                if lengths:
                    if len(lengths[0]) > 20 or not re.fullmatch(r"[0-9]+", lengths[0]):
                        raise ValueError("响应长度无效")
                    declared = int(lengths[0])
                    if not 0 < declared <= size_limit or (expected_size is not None and declared != expected_size):
                        raise ValueError("响应与大小上限或来源登记不符")
                count, digest = 0, hashlib.sha256()
                try:
                    data = doc.read1(64 * 1024)
                except (TimeoutError, ConnectionError):
                    retry_before_body()
                    continue
                if clock() >= deadline:
                    raise ValueError("下载超过时限")
                if not data:
                    raise ValueError("响应提前结束或长度不符")
                with sink() as dest:
                    while data:
                        count += len(data)
                        if count > length_budget:
                            raise ValueError("实际响应超出登记大小")
                        if dest.write(data) != len(data):
                            raise ValueError("暂存写入不完整")
                        digest.update(data)
                        if clock() >= deadline:
                            raise ValueError("下载超过时限")
                        data = doc.read1(64 * 1024)
                        if clock() >= deadline:
                            raise ValueError("下载超过时限")
                    if count == 0 or (expected_size is not None and count != expected_size) or (declared is not None and count != declared):
                        raise ValueError("响应提前结束或长度不符")
                    return count, digest.hexdigest()
    except (OSError, http.client.HTTPException):
        # Query strings and transport exception messages may carry credentials.
        raise ValueError("获取或暂存制品失败，未接受不完整内容") from None
