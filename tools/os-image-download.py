#!/usr/bin/env python3
"""Check, import or fetch operator-registered OS images; never run LOAD or upgrades."""
from __future__ import annotations

import argparse
from contextlib import ExitStack, contextmanager
import ctypes
from datetime import datetime, timezone
import errno
import fcntl
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import socket
import stat
import sys
import tempfile
import tarfile
from urllib.parse import unquote, urlsplit


VERSION_RE = re.compile(r"^[0-9]+(?:\.[0-9]+)+(?:[-_.+][0-9A-Za-z]+)*$")
HTTP_ROOT = Path(__file__).resolve().parents[1]
STATE_ROOT = Path("/var/lib/http-ztp-images")
SITE_CATALOG = Path("/etc/http-ztp/os-image-sources.json")
FAMILIES = ("eth", "ib", "nvl", "spx", "ufm")


def _network_inputs(address, *, environ=None):
    """Adapters invoked only for a registered HTTPS source and never by --check."""
    import ssl
    from urllib.request import proxy_bypass_environment
    env = os.environ if environ is None else environ
    def tls_context():
        ctx = ssl.create_default_context()
        cafile, capath = env.get("SSL_CERT_FILE"), env.get("SSL_CERT_DIR")
        if cafile or capath:
            # Some LibreSSL builds do not load these overrides via default paths.
            ctx.load_verify_locations(cafile=cafile or None, capath=capath or None)
        return ctx

    def connect(host, context, timeout):
        proxy = env.get("https_proxy", env.get("HTTPS_PROXY", ""))
        bypass = env.get("no_proxy", env.get("NO_PROXY", ""))
        if not proxy or proxy_bypass_environment(host, {"no":bypass}):
            return http.client.HTTPSConnection(host, 443, timeout=timeout, context=context)
        try:
            p = urlsplit(proxy)
            if (p.scheme != "http" or not p.hostname or p.path not in ("","/") or p.query or p.fragment
                    or re.search(r"[\x00-\x20\x7f\\]", proxy)):
                raise ValueError
            headers = {}
            if p.username is not None:
                import base64
                value = unquote(p.username) + ":" + unquote(p.password or "")
                headers["Proxy-Authorization"] = "Basic " + base64.b64encode(value.encode()).decode("ascii")
            sock = http.client.HTTPSConnection(p.hostname, p.port or 80, timeout=timeout, context=context)
            sock.set_tunnel(host, 443, headers=headers)
            return sock
        except (ValueError, UnicodeError):
            raise ValueError("HTTPS_PROXY 必须是 HTTP CONNECT 代理地址（不显示其内容）") from None
    def dns():
        try:
            ip = ipaddress.ip_address(address)
            if not ip.is_global: return False
            with socket.create_connection((str(ip), 53), timeout=5): return True
        except (TypeError, ValueError, OSError):
            return False
    def tls(host, context):
        conn = connect(host, context, 5)
        try:
            conn.connect()
            return True
        finally:
            conn.close()
    connections = ExitStack()
    def response(url, context, timeout):
        # transfer closes each response before following a redirect or retrying.
        connections.close()
        u = urlsplit(url)
        conn = connect(u.hostname, context, min(30, timeout))
        # Closing a persistent HTTP/1.1 connection also closes its unread response.
        connections.callback(conn.close)
        conn.request("GET", (u.path or "/") + (("?" + u.query) if u.query else ""))
        return conn.getresponse()
    return {"dns_probe": dns, "https_probe": tls, "response": response,
            "connections": connections, "context_factory": tls_context}


def _entry(site, kind, version):
    row = site.get(kind, {}).get(version, {})
    if not isinstance(row, dict):
        raise ValueError("来源条目不是映射")
    return row


def _queue_download(pending, site, check, kind, version, names):
    row = _entry(site, kind, version)
    url = row.get("url")
    if not url:
        print(f"{' 或 '.join(names)}：未找到，未登记该版本来源")
        return 1
    if not isinstance(url, str):
        raise ValueError("来源 URL 格式无效")
    from tools.os_image_transfer import _tls_host
    hosts = site.get("allowed_hosts")
    if not isinstance(hosts, list) or not all(isinstance(h, str) for h in hosts):
        raise ValueError("来源主机白名单无效")
    host = _tls_host(url, {h.lower() for h in hosts})
    name = urlsplit(url).path.rsplit("/", 1)[-1]
    if name not in names:
        raise ValueError("来源与声明的目标文件名不匹配")
    if check:
        print(f"{name}：缺包；已登记匹配来源，未联网")
        return 1
    if row.get("requires_login") or row.get("requires_eula"):
        print(f"{name}：厂商需要登录或许可，请使用 --import")
        return 1
    address = site.get("public_dns")
    if not address:
        raise ValueError("未登记公共 DNS 探测地址，未写入")
    pending.append((host, row, kind, version, name))
    return 0


def _download_batch(site, pending):
    """Check all selected origins before opening any response or staging a file."""
    if not pending:
        return 0
    import ssl
    from functools import cache
    transport = _network_inputs(site["public_dns"])
    with transport.pop("connections", ExitStack()):
        if len(pending) > 1:
            # One invocation, one TLS context. transfer() still checks each URL,
            # probe and space budget, without dialing the same origin twice.
            factory = cache(transport.get("context_factory", ssl.create_default_context))
            dns = cache(transport["dns_probe"])
            tls = cache(transport["https_probe"])
            transport.update(context_factory=factory, dns_probe=dns, https_probe=tls)
            try:
                ctx = factory()
                if not ctx.check_hostname or ctx.verify_mode != ssl.CERT_REQUIRED:
                    raise ValueError("必须验证 HTTPS 主机与证书")
                if not dns() or not all(tls(job[0], ctx) for job in pending):
                    raise ValueError("连通性预检未通过；未写入")
            except (OSError, http.client.HTTPException):
                raise ValueError("连通性预检未通过；未写入") from None
        rc = 0
        for _, row, kind, version, name in pending:
            rc = max(rc, _download_one(row, site["allowed_hosts"], kind, version, name, transport))
        return rc


def _download_one(row, hosts, kind, version, name, transport):
    from tools.os_image_transfer import transfer
    url = row["url"]
    load = runpy.run_path(str(Path(__file__).resolve().parents[1] / "DAY0-Prepare/11-load.py"))
    limit = row.get("max_bytes", load["SHARED_ARTIFACT_MAX_BYTES"])
    expected = row.get("size")
    with ExitStack() as lifetime:
        staged = {}
        def space(n):
            base = STATE_ROOT if STATE_ROOT.exists() else STATE_ROOT.parent
            public = HTTP_ROOT / "image"
            public = public if public.exists() else HTTP_ROOT
            if not base.is_dir() or base.stat().st_dev != public.stat().st_dev:
                return False
            ratio = row.get("free_space_ratio", 0.1)
            if type(ratio) not in {int,float} or not 0 <= ratio <= 1: return False
            return shutil.disk_usage(base).free >= n + max(64*1024*1024, int(n*ratio))
        @contextmanager
        def sink():
            STATE_ROOT.mkdir(mode=0o700, exist_ok=True)
            st = STATE_ROOT.lstat()
            if (not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) != 0o700
                    or STATE_ROOT.resolve() == HTTP_ROOT.resolve() or HTTP_ROOT.resolve() in STATE_ROOT.resolve().parents):
                raise ValueError("缓存暂存目录不安全")
            with _stage_directory_lock(STATE_ROOT):
                tmp = lifetime.enter_context(tempfile.NamedTemporaryFile(prefix="img-part-", dir=STATE_ROOT, delete=False))
                fcntl.flock(tmp.fileno(), fcntl.LOCK_EX)
            path = Path(tmp.name)
            def cleanup():
                if os.path.lexists(path) and os.path.samestat(path.lstat(), os.fstat(tmp.fileno())):
                    path.unlink()
            lifetime.callback(cleanup)
            staged["path"] = path
            yield tmp
            tmp.flush(); os.fsync(tmp.fileno())
        try:
            size, digest = transfer(url, hosts, size_limit=limit, expected_size=expected,
                                    minimum_rate=row.get("minimum_rate", 65536), redirects=3,
                                    enough_space=space, sink=sink, **transport)
        except (TypeError, OverflowError):
            raise ValueError("来源大小或吞吐参数无效") from None
        with staged["path"].open("rb") as source:
            _validate_os_header(source, kind, size)
        staged.update(size=size, sha256=digest)
        return _commit_staged(staged, name, kind, version, load)


def _validate_os_header(stream, kind, size):
    if kind == "ufm":
        try:
            tarfile.TarInfo.frombuf(stream.read(512), "utf-8", "surrogateescape")
        except tarfile.HeaderError:
            raise ValueError("UFM 输入缺少有效 tar 文件头") from None
    elif size < 1024*1024 or stream.read(9) != b"#!/bin/sh":
        raise ValueError("交换机镜像大小或文件头不匹配")


@contextmanager
def _stage_directory_lock(directory):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield fd
    finally:
        os.close(fd)


def _discard_abandoned_parts(directory):
    # Short lock only around file creation/lease or cleanup, never the copy.
    with _stage_directory_lock(directory) as dfd:
        for name in os.listdir(dfd):
            if not re.fullmatch(r"img-part-[0-9a-z_]{8}", name):
                continue
            item = os.stat(name, dir_fd=dfd, follow_symlinks=False)
            if not stat.S_ISREG(item.st_mode) or item.st_uid != os.getuid() or item.st_nlink != 1:
                continue
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)
            try:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    continue
                locked = os.fstat(fd)
                current = os.stat(name, dir_fd=dfd, follow_symlinks=False)
                if locked.st_nlink == current.st_nlink == 1 and os.path.samestat(item, locked) and os.path.samestat(locked, current):
                    os.unlink(name, dir_fd=dfd)
            finally:
                os.close(fd)


def _verified_retained(path, stage):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_size != stage["size"]:
            raise ValueError("原暂存与本次摘要记录不匹配")
        _require_single_public_link(info)
        check = hashlib.sha256()
        for block in iter(lambda: f.read(1024*1024), b""):
            check.update(block)
        if check.hexdigest() != stage["sha256"]:
            raise ValueError("原暂存与本次摘要记录不匹配")


def _require_single_public_link(info):
    if info.st_nlink != 1:
        raise ValueError("共享镜像有额外硬链接；未改动。请管理员核实镜像与暂存来源，恢复单链接后重试")


def _receipt_manages(load, root, name, kind, version):
    directory = root / load["SHARED_ARTIFACT_RECEIPT_DIR"]
    if not os.path.lexists(directory):
        return False
    st = directory.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != root.stat().st_uid or stat.S_IMODE(st.st_mode) != 0o755:
        raise ValueError("共享 receipt 目录不安全，未提交")
    entries = list(directory.iterdir())
    if not 0 < len(entries) <= load["SHARED_ARTIFACT_RECEIPT_MAX_ENTRIES"]:
        raise ValueError("共享 receipt 数量无效，未提交")
    try:
        for p in entries:
            if not re.fullmatch(r"[0-9a-f]{64}\.json", p.name):
                raise ValueError("共享 receipt 文件名无效")
            data, _ = load["_stable_regular_bytes"](p, "receipt", maximum_size=load["SHARED_ARTIFACT_RECEIPT_MAX_BYTES"],
                                                    required_uid=st.st_uid, exact_mode=0o600)
            receipt = load["_parse_shared_artifact_receipt"](data)
            if p.stem != receipt["archive_sha256"]:
                raise ValueError("共享 receipt 身份不匹配")
            for asset in receipt["artifacts"]:
                if asset["target"] == "image/" + name or any(c["family"] == kind and c["version"] == version for c in asset["consumers"]):
                    return True
    except load["LoadError"]:
        raise ValueError("共享 receipt 无法核实，未提交") from None
    return False


def _import_image(source, name, kind, version, *, size_limit=None):
    if source.name != name:
        raise ValueError("导入文件名不等于项目声明，不改名导入")
    load = runpy.run_path(str(Path(__file__).resolve().parents[1] / "DAY0-Prepare/11-load.py"))
    STATE_ROOT.mkdir(mode=0o700, exist_ok=True)
    limit = load["SHARED_ARTIFACT_MAX_BYTES"] if size_limit is None else size_limit
    if type(limit) is not int or limit <= 0:
        raise ValueError("来源条目大小上限无效")
    with stage_local_switch(source, HTTP_ROOT, STATE_ROOT, max_bytes=limit, family=kind) as stage:
        return _commit_staged(stage, name, kind, version, load)


def _rename_noreplace_at(
    source_descriptor: int, source_name: str,
    destination_descriptor: int, destination_name: str,
) -> None:
    """Atomically publish one inode between two held directory identities without overwriting."""
    libc = ctypes.CDLL(None, use_errno=True)
    result = None
    if sys.platform.startswith("linux"):
        renameat2 = getattr(libc, "renameat2", None)
        if renameat2 is not None:
            renameat2.argtypes = (
                ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint,
            )
            renameat2.restype = ctypes.c_int
            result = renameat2(
                source_descriptor, os.fsencode(source_name),
                destination_descriptor, os.fsencode(destination_name), 1,
            )
    elif sys.platform == "darwin":
        renameatx = getattr(libc, "renameatx_np", None)
        if renameatx is not None:
            renameatx.argtypes = (
                ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint,
            )
            renameatx.restype = ctypes.c_int
            result = renameatx(
                source_descriptor, os.fsencode(source_name),
                destination_descriptor, os.fsencode(destination_name), 0x00000004,
            )
    if result == 0:
        return
    if result not in {None, 0}:
        number = ctypes.get_errno()
        if number not in {errno.ENOSYS, errno.EINVAL, errno.ENOTSUP}:
            raise OSError(number, os.strerror(number), destination_name)
    os.link(
        source_name, destination_name,
        src_dir_fd=source_descriptor, dst_dir_fd=destination_descriptor,
        follow_symlinks=False,
    )
    try:
        os.unlink(source_name, dir_fd=source_descriptor)
    except BaseException:
        os.unlink(destination_name, dir_fd=destination_descriptor)
        raise


def _commit_staged(stage, name, kind, version, load):
    from tools.deployment_lock import deployment_lock, DeploymentLockError
    publish = _rename_noreplace_at
    path = stage["path"]
    try:
        with deployment_lock(HTTP_ROOT), ExitStack() as resources:
            _discard_abandoned_parts(STATE_ROOT)
            if _receipt_manages(load, HTTP_ROOT, name, kind, version):
                raise ValueError("共享 receipt 管理此制品，只报告、不写入")
            directory = HTTP_ROOT / "image"
            created = not os.path.lexists(directory)
            if created:
                directory.mkdir(mode=0o755)
            target = directory / name
            if os.path.lexists(target):
                raise ValueError("目标已存在，未覆盖")
            parent_fds = []
            for d in (STATE_ROOT, directory):
                fd = os.open(d, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
                resources.callback(os.close, fd)
                parent_fds.append(fd)
                st = os.fstat(fd)
                if st.st_uid != os.getuid() or st.st_mode & 0o022:
                    raise ValueError("暂存或发布目录属主、权限不符")
            srcfd, dstfd = parent_fds
            if created:
                os.fchmod(dstfd, 0o755)
            log = os.open("records.jsonl", os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_WRONLY | os.O_APPEND,
                          0o600, dir_fd=srcfd)
            resources.callback(os.close, log)
            st = os.fstat(log)
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) != 0o600:
                raise ValueError("导入结果记录不是自有 0600 普通文件")
            kept = STATE_ROOT / stage["sha256"]
            if os.path.lexists(kept):
                _verified_retained(kept, stage)
                path = kept
            os.chmod(path, 0o644)
            ident = path.stat()
            record = json.dumps({"key":kind+":"+version, "sha256":stage["sha256"], "size":stage["size"], "path":str(target),
                                 "uid":os.getuid(), "time":datetime.now(timezone.utc).isoformat()}, ensure_ascii=True).encode()+b"\n"
            publish(srcfd, path.name, dstfd, name)
            try:
                os.fsync(dstfd)
                if os.write(log, record) != len(record):
                    raise OSError("short record")
                os.fsync(log)
                os.fsync(srcfd)
            except BaseException:
                if os.path.samestat(ident, os.stat(name, dir_fd=dstfd, follow_symlinks=False)):
                    os.unlink(name, dir_fd=dstfd)
                os.ftruncate(log, st.st_size)
                raise
            print(f"{name}：制品提交成功，已记录大小和 sha256")
            return 0
    except DeploymentLockError as exc:
        if not isinstance(exc.__cause__, BlockingIOError):
            raise ValueError("部署锁验证失败，未提交") from None
        kept = STATE_ROOT / stage["sha256"]
        try:
            os.link(path, kept)
        except FileExistsError:
            _verified_retained(kept, stage)
        print("部署占用，未提交；保留已校验暂存 " + stage["sha256"])
        return 1


@contextmanager
def stage_local_switch(source, http_root, state, *, max_bytes, family="eth"):
    """Copy one declared local OS file; yield sealed metadata, never a published file."""
    http = http_root.resolve(strict=True)
    directory = state.resolve(strict=True)
    st = state.lstat()
    if (directory == http or http in directory.parents or not stat.S_ISDIR(st.st_mode)
            or st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) != 0o700):
        raise ValueError("暂存必须为 HTTP_ROOT 之外的自有 0700 实际目录")
    image = http / "image"
    public = image.lstat() if os.path.lexists(image) else http.stat()
    if not stat.S_ISDIR(public.st_mode) or st.st_dev != public.st_dev:
        raise ValueError("暂存与实际 image 目录不在同一文件系统")
    meta = source.lstat()
    minimum = 512 if family == "ufm" else 1024*1024
    if not stat.S_ISREG(meta.st_mode) or not minimum <= meta.st_size <= max_bytes:
        raise ValueError("本地输入不是允许大小的普通镜像")
    fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with ExitStack() as resources:
        src = resources.enter_context(os.fdopen(fd, "rb"))
        before = os.fstat(fd)
        if not os.path.samestat(meta, before):
            raise ValueError("本地输入身份或镜像文件头不匹配")
        _validate_os_header(src, family, before.st_size)
        src.seek(0)
        with _stage_directory_lock(directory):
            tmp = resources.enter_context(tempfile.NamedTemporaryFile(prefix="img-part-", dir=directory, delete=False))
            fcntl.flock(tmp.fileno(), fcntl.LOCK_EX)
        path = Path(tmp.name)
        try:
            digest = hashlib.sha256()
            count = 0
            for chunk in iter(lambda: src.read(1024*1024), b""):
                count += len(chunk)
                if count > min(before.st_size, max_bytes):
                    raise ValueError("复制期间本地输入大小改变")
                tmp.write(chunk)
                digest.update(chunk)
            after = os.fstat(fd)
            if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (count, after.st_mtime_ns, after.st_ctime_ns):
                raise ValueError("复制期间本地输入改变")
            tmp.flush()
            os.fsync(tmp.fileno())
            yield {"path": path, "sha256": digest.hexdigest(), "size": count}
        finally:
            if path.exists() and os.path.samestat(path.lstat(), os.fstat(tmp.fileno())):
                path.unlink()


def _site_catalog(path, project):
    """Read an explicit non-published site override for this offline check, never the artifact."""
    actual = path.resolve()
    if any(actual == root or root in actual.parents for root in (HTTP_ROOT.resolve(), project.resolve())):
        raise ValueError("站点来源清单不能位于项目或发布根内")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("站点来源清单含重复键")
            result[key] = value
        return result
    with os.fdopen(fd, "rb") as stream:
        meta = os.fstat(stream.fileno())
        if not stat.S_ISREG(meta.st_mode) or meta.st_size > 1024*1024:
            raise ValueError("站点来源清单不是有效的普通文件")
        raw = stream.read(1024*1024+1)
    try:
        if len(raw) > 1024*1024:
            raise ValueError
        doc = json.loads(raw, object_pairs_hook=unique)
    except (ValueError, RecursionError):
        raise ValueError("站点来源清单格式无效") from None
    if not isinstance(doc, dict) or not isinstance(doc.get("enabled", {}), dict):
        raise ValueError("站点清单及 enabled 必须为映射")
    for kind in ("ufm", "spx", "eth", "ib", "nvl"):
        if kind in doc.get("enabled", {}) and type(doc["enabled"][kind]) is not bool:
            raise ValueError(f"enabled.{kind} 必须为布尔值")
    return doc


def _registered_ufm_url(site, version, name):
    rows = site.get("ufm", {})
    if not isinstance(rows, dict):
        raise ValueError("UFM 来源项须按版本登记")
    if version not in rows:
        return False
    row = rows[version]
    if not isinstance(row, dict):
        raise ValueError("UFM 来源项必须是映射")
    url = row.get("url")
    if url is None or url == "":
        return False
    if not isinstance(url, str) or re.search(r"[\x00-\x20\x7f]", url):
        raise ValueError("UFM 来源 URL 无效")
    try:
        parts = urlsplit(url)
        host = parts.hostname
        port = parts.port
    except ValueError:
        raise ValueError("UFM 来源 URL 无效") from None
    if parts.scheme != "https" or not host or parts.username is not None or parts.password is not None or parts.fragment:
        raise ValueError("UFM 来源必须是无用户信息的 HTTPS 地址")
    allowed = site.get("allowed_hosts")
    if not isinstance(allowed, list) or not all(isinstance(item,str) for item in allowed) or host.lower() not in [item.lower() for item in allowed]:
        raise ValueError("UFM 来源主机不在白名单")
    if (port is not None and port != 443) or not re.fullmatch(r"/[A-Za-z0-9_./+-]+", parts.path) or {"..","."}.intersection(parts.path.split("/")):
        raise ValueError("UFM 来源路径无效")
    if parts.path.rsplit("/",1)[-1] != name:
        raise ValueError("UFM 来源与声明的目标文件名不匹配")
    return True


def _matching_import_record(target, key):
    if not os.path.lexists(STATE_ROOT):
        return None
    st = STATE_ROOT.lstat()
    if os.geteuid() != 0 and stat.S_ISDIR(st.st_mode) and st.st_uid == 0 and stat.S_IMODE(st.st_mode) == 0o700:
        return None
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) != 0o700:
        raise ValueError("本机结果记录目录不安全")
    try:
        fd = os.open(STATE_ROOT / "records.jsonl", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    except PermissionError:
        if os.geteuid() != 0:
            return None
        raise
    match = None
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) != 0o600 or st.st_nlink != 1:
            raise ValueError("本机结果记录不安全")
        while True:
            line = f.readline(16385)
            if not line: break
            try:
                if len(line) > 16384: raise ValueError
                record = json.loads(line)
                if not isinstance(record, dict): raise ValueError
                if record.get("path") == str(target) and record.get("key") == key:
                    if type(record.get("size")) is not int or not re.fullmatch(r"[0-9a-f]{64}", record.get("sha256", "")):
                        raise ValueError
                    match = record
            except (TypeError, ValueError):
                raise ValueError("本机结果记录格式无效") from None
    return match


def _offline_ufm(pending, site, name, source=None, check=True):
    version = name[len("ufm-appliance-"):-len("-omu.x86_64.tar")]
    known = _registered_ufm_url(site, version, name)
    directory = HTTP_ROOT / "image"
    if source is not None and source.name != name:
        raise ValueError("导入包名与 UFM 声明不符")
    try:
        if not stat.S_ISDIR(directory.lstat().st_mode):
            raise ValueError("UFM 目标目录不是实际目录，未检查制品")
        info = (directory / name).lstat()
    except FileNotFoundError:
        if source is not None:
            limit = _entry(site, "ufm", version).get("max_bytes")
            return _import_image(source, name, "ufm", version, size_limit=limit)
        if not check:
            return _queue_download(pending, site, False, "ufm", version, (name,))
        print("缺包；" + ("已登记匹配来源（仅清单匹配，未联网）" if known else "未登记该版本来源"))
        return 1
    if not stat.S_ISREG(info.st_mode):
        raise ValueError("UFM 同名目标不是普通文件，不跟随或覆盖")
    _require_single_public_link(info)
    if info.st_size == 0:
        print("0 字节占位；未覆盖")
    else:
        target = directory / name
        record = _matching_import_record(target, "ufm:" + version)
        if record is not None:
            if record["size"] != info.st_size:
                raise ValueError("UFM 字节大小与本机导入记录不符")
            try:
                _verified_retained(target, record)
            except ValueError:
                raise ValueError("UFM 镜像与本机导入记录摘要不符") from None
            print(f"{name}：已核对本机导入记录、大小和 sha256")
            return 0
        print("UFM 已存在，未验证；未读取或修改镜像")
    return 1


def _project_document(stream):
    root = str(Path(__file__).resolve().parent.parent)
    if root not in sys.path:
        sys.path.insert(0, root)
    from tools.project_contract import safe_load_global_yaml
    import yaml
    try:
        return safe_load_global_yaml(stream)
    except (yaml.YAMLError, ValueError):
        raise ValueError("01-global.yaml 无效：检查 YAML 格式和重复键") from None


def declared_ufm_image(stream):
    """Read the declared UFM target name, not a proof that an artifact exists."""
    return _ufm_name(_project_document(stream))


class _Undeclared(ValueError):
    """No declaration for an optional family; malformed declarations are not optional."""


def _ufm_name(document):
    if isinstance(document, dict) and "servers" not in document:
        raise _Undeclared("servers.ufm.version 未声明")
    servers = document.get("servers") if isinstance(document, dict) else None
    if not isinstance(servers, list):
        raise ValueError("servers.ufm.version 未声明：servers 应为列表")
    found = []
    for record in servers:
        if not isinstance(record, dict) or len(record) != 1:
            raise ValueError("servers 每项应为单键映射")
        family, policy = next(iter(record.items()))
        if isinstance(family, str) and family.strip().casefold() == "ufm":
            found.append(policy)
    if not found:
        raise _Undeclared("servers.ufm.version 未声明")
    if len(found) != 1 or not isinstance(found[0], dict):
        raise ValueError("servers 中必须只有一个 ufm 映射")
    if "version" not in found[0]:
        raise _Undeclared("servers.ufm.version 未声明")
    version = found[0].get("version")
    if not isinstance(version, str) or not VERSION_RE.fullmatch(version.strip()):
        raise ValueError("servers.ufm.version 缺失或格式无效")
    return f"ufm-appliance-{version.strip()}-omu.x86_64.tar"


def _declared_switch_version(doc, kind):
    if kind == "spx" and isinstance(doc, dict) and "switches" not in doc:
        raise _Undeclared("switches.spx.version 未声明")
    switches = doc.get("switches") if isinstance(doc, dict) else None
    if not isinstance(switches, list) or not all(isinstance(s, dict) and len(s) == 1 for s in switches):
        raise ValueError("global.switches 必须是单键映射列表")
    matches = [s[kind] for s in switches if kind in s]
    if not matches:
        raise _Undeclared(f"switches.{kind}.version 未声明")
    if kind == "spx" and len(matches) == 1 and isinstance(matches[0], dict) and "version" not in matches[0]:
        raise _Undeclared("switches.spx.version 未声明")
    version = str(matches[0].get("version") or "").strip() if len(matches) == 1 and isinstance(matches[0], dict) else ""
    if kind not in {"nvl", "ib"} and not VERSION_RE.fullmatch(version):
        raise ValueError(f"switches.{kind}.version 未声明或格式无效")
    return version


def _existing_switch_image(project, names, *, on_missing=None, allow_project=True):
    """S6: no fetch, copy or verification claim; LOAD owns the eventual copy."""
    shared = HTTP_ROOT / "image"
    if os.path.lexists(shared) and not stat.S_ISDIR(shared.lstat().st_mode):
        raise ValueError("共享镜像目录不是实际目录")
    with ExitStack() as readers:
        placeholders = []
        def payload(directory, name):
            try:
                fd = os.open(directory / name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
            except FileNotFoundError:
                return None
            stream = readers.enter_context(os.fdopen(fd, "rb"))
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise ValueError("同名镜像不是普通文件")
            if directory == shared:
                _require_single_public_link(info)
            if info.st_size == 0:
                placeholders.append(name)
                location = "共享" if directory == shared else "项目"
                print(f"{location}目录同名镜像为 0 字节占位；未覆盖")
                return None
            if info.st_size < 1024 * 1024 or stream.read(9) != b"#!/bin/sh":
                raise ValueError("同名镜像不符合 LOAD 的大小或文件头要求")
            return stream

        # LOAD prefers its first usable spelling, then shared over project for
        # that spelling. All populated alternatives must agree.
        found = []
        for name in names:
            for directory in ((shared, project) if allow_project else (shared,)):
                stream = payload(directory, name)
                if stream is not None:
                    found.append((name, directory, stream))
        if found:
            name, directory, first = found[0]
            for _, _, other in found[1:]:
                first.seek(9)
                for chunk in iter(lambda: first.read(1024 * 1024), b""):
                    if other.read(len(chunk)) != chunk:
                        raise ValueError("项目或共享同版本镜像内容不同")
                if other.read(1):
                    raise ValueError("项目或共享同版本镜像内容不同")
            if directory == shared:
                print(f"{name}：共享镜像已存在，未验证；跳过下载")
            else:
                print(f"{name}：项目目录已有同名镜像，load 会复制；跳过下载")
            return 0
    if on_missing is not None and not placeholders:
        return on_missing()
    print(f"{' 或 '.join(names)}：未找到可用镜像，未下载")
    return 1


def _target_status(pending, project, names, kind, version, source, site, check):
    if source is not None and source.name not in names:
        raise ValueError("导入文件名不等于项目声明，不改名导入")
    importer = ((lambda: _import_image(source, source.name, kind, version,
                                        size_limit=_entry(site, kind, version).get("max_bytes"))) if source
                else (lambda: _queue_download(pending, site, check, kind, version, names)))
    return _existing_switch_image(project, names, on_missing=importer, allow_project=kind != "spx")


def _spx_name(site, version):
    # SPX has its own switched-on version but today's LOAD only copies the
    # ETH target. Do not invent a vendor filename or claim a project copy.
    row = site["spx"].get(version, {})
    if not isinstance(row, dict):
        raise ValueError("SPX 来源项必须为映射")
    name = row.get("file")
    if row.get("url"):
        url = row["url"]
        from tools.os_image_transfer import _tls_host
        hosts = site.get("allowed_hosts")
        if not isinstance(hosts, list) or not all(isinstance(h, str) for h in hosts):
            raise ValueError("来源主机白名单无效")
        _tls_host(url, {h.lower() for h in hosts})
        registered = urlsplit(url).path.rsplit("/", 1)[-1]
        if name is not None and name != registered:
            raise ValueError("SPX 来源文件名与登记 URL 不符")
        name = registered
    if name is None:
        return None
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_+.\-]{0,190}\.bin", name):
        raise ValueError("SPX 来源未给出安全的镜像文件名")
    return name


def _ib_policy(doc):
    from tools.ibsw_upgrade_contract import normalize_upgrade
    from tools.project_contract import validate_optional_ib_upgrade
    try:
        validated = validate_optional_ib_upgrade(doc)
        policy = (normalize_upgrade(doc, selected=("os",), method="local")
                  if validated is not None and "os" in validated[2] else None)
    except ValueError:
        raise ValueError("IB OS 升级合同无效，未准备") from None
    return policy


def _future_ib_os(policy):
    stages = policy.os_stages or tuple((i,) for i in range(len(policy.os)))
    accepted = {policy.os[i].file for group in stages[1:] for i in group}
    accepted.add(policy.os[stages[-1][0]].file)
    return stages, accepted


def _ib_os_status(pending, project, doc, policy, target, load, source, site, check):
    aliases = load["_image_filename_candidates"](target)
    if policy is None:
        from tools.project_contract import _ibsw_version
        version = _ibsw_version(_declared_switch_version(doc, "ib"))
        return _target_status(pending, project, aliases, "ib", version, source, site, check)
    stages, accepted = _future_ib_os(policy)
    if source is not None and source.name not in accepted:
        raise ValueError("导入文件不在项目声明的后续 OS 阶段")
    shared = HTTP_ROOT / "image"
    if os.path.lexists(shared) and not stat.S_ISDIR(shared.lstat().st_mode):
        raise ValueError("共享镜像目录不是实际目录")
    rc = 0
    for group in stages[1:-1]:  # first is the installed starting point, last is handled once below
        options = [policy.os[i] for i in group]
        first = options[0]
        if Path(first.path).parent.resolve() != shared.resolve():
            print(f"{first.file}：路径不一致，未准备")
            rc = 1
            continue
        for item in options:  # keep the existing route; never fill an earlier alternative
            entry = shared / item.file
            if os.path.lexists(entry):
                _require_single_public_link(entry.lstat())
            try:
                present = load["_image_has_payload"](shared / item.file, item.file)
            except load["LoadError"]:
                present = False
            if present:
                print(f"{item.version}：{item.file} 已存在，未验证；跳过下载")
                break
        else:
            known_name = (load["_NVOS_LEGACY_IMAGE_RE"].fullmatch(first.file)
                          or load["_NVOS_MODERN_IMAGE_RE"].fullmatch(first.file))
            if known_name and source is not None and source.name == first.file and not os.path.lexists(shared / first.file):
                rc = max(rc, _import_image(source, first.file, "ib", first.version,
                                           size_limit=_entry(site, "ib", first.version).get("max_bytes")))
                continue
            if not known_name:
                reason = "无可登记来源"
            elif os.path.lexists(shared / first.file):
                reason = "占位或不可用，不覆盖"
            elif source is None and _entry(site, "ib", first.version).get("url"):
                rc = max(rc, _queue_download(pending, site, check, "ib", first.version, (first.file,)))
                continue
            else:
                reason = "未找到，未准备"
            print(f"{first.version}：{first.file}：{reason}")
            rc = 1
    final = policy.os[stages[-1][0]]
    if final.file not in aliases:
        print(f"{final.file}：IB 升级目标名不在 LOAD 目标名中；不改名、不推定可共用")
        return max(1, _existing_switch_image(project, aliases))
    if Path(final.path).parent.resolve() != shared.resolve():
        # A LOAD target may be usable here, but do not claim the upgrade tool
        # will find it through a different package_dir.
        print("IB 升级目标的合同路径与 LOAD 资产目录不一致")
        rc = 1
    return max(rc, _target_status(pending, project, (final.file,), "ib", final.version,
                                  source if source and source.name == final.file else None, site, check or source is not None))


def _switch_selection(args):
    public = json.loads(Path(__file__).with_name("os-image-sources.json").read_text(encoding="utf-8"))
    if "enabled" in public:
        raise ValueError("公开来源清单不能设置启用开关")
    site = _site_catalog(args.catalog, args.project) if args.catalog else {}
    for kind in FAMILIES:
        rows = site.get(kind, {})
        if not isinstance(rows, dict):
            raise ValueError("站点来源项须按版本登记")
        site[kind] = {**public[kind], **rows}
    site.setdefault("allowed_hosts", public["allowed_hosts"])
    site.setdefault("public_dns", public.get("public_dns"))
    enabled = site.get("enabled", {})
    active = {k for k in FAMILIES if enabled.get(k, k in {"eth", "ib"})}
    no_urls = sorted(k.upper() for k in active
                     if not any(isinstance(row, dict) and row.get("url") for row in site[k].values()))
    if no_urls:
        print("已启用但未登记 URL：" + "、".join(no_urls))
    all_types = "all" in args.type
    requested = set(FAMILIES if all_types else args.type)
    for kind in FAMILIES:
        if kind not in active and kind in requested:
            label = " SPX 声明" if kind == "spx" else "该类型声明"
            print(f"{kind.upper()} 开关关闭；未读取{label}")
            requested.discard(kind)
    if not requested:
        return 1 if args.import_path else 0
    with (args.project / "01-global.yaml").open(encoding="utf-8") as stream:
        doc = _project_document(stream)
    if all_types and args.all_declared:
        declarations = doc.get("switches", []) if isinstance(doc, dict) else []
        if not isinstance(declarations, list):
            raise ValueError("global.switches 必须是列表")
        for kind in {"eth", "ib", "nvl"}:
            if not any(isinstance(s, dict) and kind in s for s in declarations):
                requested.discard(kind)
    nvos = requested & {"ib", "nvl"}
    if nvos or not args.all_declared or args.deployment_scope != "all" or args.switch_scope is not None:
        # The production parser owns both CSV schemas and scope validation. Load
        # definitions only; never run LOAD main, activate projects or install.
        load = runpy.run_path(str(Path(__file__).resolve().parents[1] / "DAY0-Prepare/11-load.py"))
        from tools.project_contract import detect_global_schema_version
        try:
            dep = load["validate_deployment_scope_options"](args)
            switch = load["validate_switch_scope_options"](args, dep)
            if switch != "all":
                requested &= ({"spx", "eth"} if switch == "eth" else {switch})
            if not args.all_declared:
                kinds = load["load_device_types"](args.project / "02-devices_config.csv", detect_global_schema_version(doc), switch_scope=switch)
                if dep == "air" or "server_ufm" not in kinds:
                    requested.discard("ufm")
                if dep == "air":
                    kinds = {"eth"}
                elif dep == "prod":
                    kinds = kinds - {"air"}
                kinds = load["filter_device_types_for_switch_scope"](kinds, switch)
                requested -= {"ib", "nvl"} - kinds
                if not kinds & {"spx", "eth_spx"}:
                    requested.discard("spx")
                # O8(a) suppresses the SPX rows' existing ETH requirement only
                # when this invocation actually selects a declared SPX version.
                # With SPX off or unrequested, never inspect its future field.
                dedicated = "spx" in requested and any(
                    isinstance(item, dict) and isinstance(item.get("spx"), dict)
                    and item["spx"].get("version") for item in (doc.get("switches") or []))
                if not (kinds & {"eth", "air"} or (not dedicated and kinds & {"spx", "eth_spx"})):
                    requested.discard("eth")
            elif dep == "air":
                requested.discard("spx")
            if nvos and requested & {"ib", "nvl"}:
                # R6-10 concerns images LOAD will share, even if the request
                # names only one family. Never let type filtering hide a clash.
                applicable = {"ib", "nvl"} if switch == "all" else {switch}
                if args.all_declared:
                    switches = doc.get("switches", [])
                    applicable &= {kind for kind in ("ib", "nvl") if isinstance(switches, list) and any(isinstance(s, dict) and kind in s for s in switches)}
                else:
                    applicable &= kinds
                targets = {}
                for kind in requested.intersection({"ib","nvl"}) | (applicable if applicable == {"ib","nvl"} else set()):
                    version = _declared_switch_version(doc, kind)
                    targets[kind] = f'nvosv{load["_version_filename"](version)}amd64.bin'
                if applicable == {"ib", "nvl"} and targets["ib"] == targets["nvl"]:
                    print(f'IB/NVL 镜像冲突：LOAD 对两类设备共用同一个文件 {targets["nvl"]}；请人工确认，不准备')
                    return 1
        except load["LoadError"]:
            raise ValueError("项目设备 CSV、部署范围或 NVOS 版本格式无效；没有按声明补选") from None
    if not requested:
        print("当前项目和范围没有选中的镜像")
        return 1 if args.import_path else 0
    policy = _ib_policy(doc) if "ib" in requested else None
    # An import supplies exactly one file, even when --type defaults to all.
    # Match only after the same enable/inventory/role/IB conflict filters as a download.
    if args.import_path is not None and len(requested) > 1:
        choices = {}
        if "eth" in requested:
            choices["eth"] = {"cumulus-linux-" + _declared_switch_version(doc, "eth") + "-mlx-amd64.bin"}
        if "spx" in requested:
            try:
                choices["spx"] = {_spx_name(site, _declared_switch_version(doc, "spx"))}
            except _Undeclared as exc:
                print(exc)
        if "ufm" in requested:
            try:
                choices["ufm"] = {_ufm_name(doc)}
            except _Undeclared as exc:
                print(exc)
        if "nvl" in requested:
            choices["nvl"] = set(load["_image_filename_candidates"](targets["nvl"]))
        if "ib" in requested:
            choices["ib"] = _future_ib_os(policy)[1] if policy else set(load["_image_filename_candidates"](targets["ib"]))
        requested = {k for k in choices if args.import_path.name in choices[k]}
        if len(requested) != 1:
            raise ValueError("导入原名未唯一匹配已选范围的声明；请核对 --type 与文件名")
    pending = []
    rc = 0
    if "eth" in requested:
        version = _declared_switch_version(doc, "eth")
        name = f"cumulus-linux-{version}-mlx-amd64.bin"
        rc = _target_status(pending, args.project, (name,), "eth", version, args.import_path, site, args.check)
    if "spx" in requested:
        try:
            version = _declared_switch_version(doc, "spx")
        except _Undeclared as exc:
            print(exc, file=sys.stderr)
            rc = 2
        else:
            name = _spx_name(site, version)
            if name is None:
                print(f"SPX 声明版本：{version}；未登记确切镜像名，未准备")
                rc = max(rc, 1)
            else:
                rc = max(rc, _target_status(pending, args.project, (name,), "spx", version, args.import_path, site, args.check))
    if "nvl" in requested:
        rc = max(rc, _target_status(pending, args.project, load["_image_filename_candidates"](targets["nvl"]), "nvl",
                                    _declared_switch_version(doc, "nvl"), args.import_path, site, args.check))
    if "ib" in requested:
        rc = max(rc, _ib_os_status(pending, args.project, doc, policy, targets["ib"], load, args.import_path, site, args.check))
    if "ufm" in requested:
        try:
            name = _ufm_name(doc)
        except _Undeclared as exc:
            print(exc, file=sys.stderr)
            rc = 2
        else:
            print("UFM 声明目标：" + name)
            rc = max(rc, _offline_ufm(pending, site, name, args.import_path, args.check))
    return max(rc, _download_batch(site, pending))


_COMPONENT_TYPE_CHOICES = ("all", "os", "cumulus", "nvos", "bios", "cpld", "ufm", "ib", "eth", "spx", "nvl")


def _expand_component_types(raw_types: list[str] | None) -> list[str]:
    if not raw_types:
        return ["all"]
    expanded: list[str] = []
    for item in raw_types:
        if item == "all":
            expanded.append("all")
        elif item == "os":
            expanded.extend(("eth", "spx", "ib", "nvl"))
        elif item == "cumulus":
            expanded.extend(("eth", "spx"))
        elif item == "nvos":
            expanded.extend(("ib", "nvl"))
        elif item in {"bios", "cpld"}:
            # Switch firmware packages live under firmware/, not OS image check; skip gracefully
            continue
        else:
            expanded.append(item)
    return list(dict.fromkeys(expanded))


def main(argv=None):
    root = str(Path(__file__).resolve().parents[1])
    if root not in sys.path:
        sys.path.insert(0, root)
    from tools import cli_args

    parser = cli_args.create_parser(description="检查项目声明的缺失 OS 包；不触发 load、升级或部署。")
    cli_args.reject_retired_flag(parser, "--type", replacement="--component-type")
    comp_help = cli_args.format_param_help(
        cli_args.CLI_PARAMETER_SPECS["component_type"],
        choices=_COMPONENT_TYPE_CHOICES,
        help_extra="可重复指定多次。",
    )
    parser.add_argument(
        "--component-type",
        dest="type",
        choices=_COMPONENT_TYPE_CHOICES,
        action="append",
        help=comp_help,
    )
    proj_group = parser.add_mutually_exclusive_group()
    cli_args.add_project_dir_arg(parser, dest="project_dir", mutex_group=proj_group)
    cli_args.add_project_arg(parser, dest="project_opt", mutex_group=proj_group)
    parser.add_argument(
        "--all-declared", action="store_true",
        help="检查项目配置中声明的全部镜像类型（含默认关闭项）。取值格式：布尔开关。默认仅按启用与设备表筛选。约束：只读检查/导入范围。",
    )
    scope = parser.add_mutually_exclusive_group()
    scope.add_argument(
        "--deployment-scope", choices=("all", "prod", "air"), default="all",
        help=cli_args.format_param_help(cli_args.CLI_PARAMETER_SPECS["deployment_scope"], choices=("all", "prod", "air"), default="all"),
    )
    scope.add_argument(
        "--prod", dest="deployment_scope", action="store_const", const="prod",
        help="仅针对生产环境（等价于 --deployment-scope prod）。取值格式：布尔开关。默认 all。约束：与 --air/--deployment-scope 互斥。",
    )
    scope.add_argument(
        "--air", dest="deployment_scope", action="store_const", const="air",
        help="仅针对 AIR 仿真环境（等价于 --deployment-scope air）。取值格式：布尔开关。默认 all。约束：与 --prod/--deployment-scope 互斥。",
    )
    parser.add_argument(
        "--switch", dest="switch_scope", choices=("eth", "ib", "nvl"),
        help="限定交换机网络族。可选值：eth；ib；nvl。默认不限定。约束：仅筛选对应网络族镜像。",
    )
    action = parser.add_mutually_exclusive_group()
    action.add_argument(
        "--check", action="store_true",
        help="只报告本地镜像与来源状态，不联网下载也不写入。取值格式：布尔开关。默认关闭。约束：与 --import 互斥。",
    )
    action.add_argument(
        "--import", dest="import_path", type=Path,
        help="从本地已下载文件校验并原子导入缺失镜像。取值格式：本地文件路径。默认关闭。约束：与 --check 互斥。",
    )
    parser.add_argument(
        "--catalog", type=Path,
        help=f"显式指定镜像来源目录 JSON 文件路径。取值格式：可读 JSON 路径。默认 {SITE_CATALOG}。约束：仅读取白名单与摘要。",
    )
    args = parser.parse_args(argv)
    if not args.check and os.geteuid() != 0:
        print("需要 root 身份执行镜像检查", file=sys.stderr)
        return 2
    raw_proj = args.project_dir or args.project_opt
    if raw_proj is not None:
        from tools import project_loader
        cand = Path(raw_proj).expanduser()
        args.project = cand if (cand.is_absolute() or cand.exists()) else (HTTP_ROOT / "DAY0-Prepare" / raw_proj)
    else:
        args.project = None
    if args.project is None:
        from tools.project_pointer import active_project_dir, ActiveProjectPointerError
        try:
            args.project = active_project_dir(HTTP_ROOT)
        except (OSError, ActiveProjectPointerError):
            print("活动项目指针无效或项目不可用", file=sys.stderr)
            return 2
        if args.project is None:
            print("没有活动项目，请明确指定 --project-dir", file=sys.stderr)
            return 2
    if args.catalog is None and os.path.lexists(SITE_CATALOG):
        args.catalog = SITE_CATALOG
    args.type = _expand_component_types(args.type)
    try:
        return _switch_selection(args)
    except OSError:
        print("无法读取指定项目或同名镜像", file=sys.stderr)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    raise SystemExit(main())
