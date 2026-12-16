"""Native management LOAD receipts. The caller holds and revalidates its original deployment lock."""
from contextlib import ExitStack
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat


RECORD_UID = 0
LIMIT = 64 * 1024
ATTEMPT = re.compile(r"attempt-([0-9a-f]{32})\.json")
RID = re.compile(r"[0-9a-f]{20}")
SUCCESS = "current_success.json"
DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def _unique(pairs):
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError("duplicate Native receipt field")
        obj[k] = v
    return obj


def _key(s):
    return s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns


def _read(fd, name, *, private=True):
    get = lambda: os.stat(name, dir_fd=fd, follow_symlinks=False)
    old = get()
    bound = LIMIT if private else 32*1024*1024
    if (not stat.S_ISREG(old.st_mode) or old.st_nlink != 1 or old.st_size > bound or
            private and (old.st_uid != RECORD_UID or stat.S_IMODE(old.st_mode) != 0o600)):
        raise ValueError("unsafe Native receipt or manifest")
    f = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=fd)
    with os.fdopen(f, "rb") as h:
        if _key(os.fstat(f)) != _key(old):
            raise ValueError("Native receipt changed before reading")
        raw = h.read(bound+1)
        if len(raw) != old.st_size or _key(os.fstat(f)) != _key(old) or _key(get()) != _key(old):
            raise ValueError("Native receipt changed while reading")
    return json.loads(raw, object_pairs_hook=_unique), raw


def _now():
    return datetime.now(timezone.utc).isoformat()


class Attempt:
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.stack.close()

    def check(self):
        self.guard()
        for fd, visible in ((self.proj, self.project.lstat()),
                            (self.out, os.stat("99-output-ztp", dir_fd=self.proj, follow_symlinks=False)),
                            (self.fd, os.stat("load-records", dir_fd=self.out, follow_symlinks=False))):
            if not os.path.samestat(os.fstat(fd), visible) or not stat.S_ISDIR(visible.st_mode):
                raise ValueError("rebound Native receipt directory")
        st = os.fstat(self.fd)
        if st.st_uid != RECORD_UID or stat.S_IMODE(st.st_mode) != 0o700:
            raise ValueError("unsafe Native receipt directory owner or mode")

    def put(self, name, value):
        self.check()
        data = (json.dumps(value, sort_keys=True, ensure_ascii=True, allow_nan=False)+"\n").encode()
        if len(data) > LIMIT:
            raise ValueError("Native receipt exceeds 64 KiB")
        temp = ".lr-"+secrets.token_hex(16)+".tmp"
        fd = os.open(temp, os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC, 0o600, dir_fd=self.fd)
        identity = os.fstat(fd)
        try:
            with os.fdopen(fd,"wb") as h:
                os.fchmod(h.fileno(),0o600)
                h.write(data)
                h.flush()
                os.fsync(h.fileno())
            self.check()
            if not os.path.samestat(identity, os.stat(temp, dir_fd=self.fd, follow_symlinks=False)):
                raise ValueError("Native receipt temporary file rebound")
            try:
                _read(self.fd,name)
            except FileNotFoundError:
                pass
            os.replace(temp,name,src_dir_fd=self.fd,dst_dir_fd=self.fd)
            os.fsync(self.fd)
        finally:
            try:
                leftover = os.stat(temp,dir_fd=self.fd,follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                if os.path.samestat(identity,leftover):
                    os.unlink(temp,dir_fd=self.fd)

    def identity(self, declared, expected_manifest_sha256):
        identity = dict(release_id=None,release_manifest_sha256=None,selector_target=None)
        if not isinstance(declared,str) or not RID.fullmatch(declared):
            return identity,False
        try:
            manifest,raw = _read(self.out,"current-release.json",private=False)
        except (OSError, UnicodeError, ValueError):
            return identity,False
        digest = hashlib.sha256(raw).hexdigest()
        if (not isinstance(manifest,dict) or manifest.get("schema_version") != 2
                or manifest.get("project") != self.project.name or manifest.get("release_id") != declared
                or digest != expected_manifest_sha256):
            return identity,False
        identity.update(release_id=declared,release_manifest_sha256=digest)
        try:
            target = os.readlink("current",dir_fd=self.out)
        except OSError:
            return identity,False
        if re.fullmatch(r"generations/[0-9a-f]{20}",target):
            identity["selector_target"] = target
        if target != "generations/"+declared:
            return identity,False
        try:
            generations = os.open("generations",DIR,dir_fd=self.out)
            try:
                selected = os.open(declared,DIR,dir_fd=generations)
                try:
                    _,pinned = _read(selected,"current-release.json",private=False)
                    return identity,pinned == raw
                finally:
                    os.close(selected)
            finally:
                os.close(generations)
        except (OSError, UnicodeError, ValueError):
            return identity,False

    def finish(self,result,*,release_id=None,expected_manifest_sha256=None,failure_phase=None,hosts_write=None,effective=None):
        if result not in {"committed_serving","committed_not_started","committed_then_failed","not_committed"}:
            raise ValueError("invalid Native attempt outcome")
        self.check()
        old,_ = _read(self.fd,self.name)
        if old != self.started:
            raise ValueError("Native started attempt no longer bound")
        identity,matching = self.identity(release_id,expected_manifest_sha256)
        record = dict(old,**identity)
        record.update(phase="finished",result=result,failure_phase=failure_phase,hosts_write=hosts_write,
                      finished_at=_now(),effective=old["effective"] if effective is None else effective)
        self.put(self.name,record)
        if result == "committed_serving" and matching:
            again,ok = self.identity(release_id,expected_manifest_sha256)
            if not ok or again != identity:
                raise ValueError("Native release changed before promotion")
            self.put(SUCCESS,record)


def begin(project,guard,*,invocation,effective):
    if os.geteuid() != RECORD_UID:
        raise PermissionError("Native receipts require the management writer")
    guard()
    if invocation is not None:
        fields = {"cwd","cwd_error","argv0","executable","uid","started_at_utc","display_tz","argv"}
        if (type(invocation) is not dict or set(invocation) != fields or
                type(invocation["uid"]) is not int or
                any(v is not None and not isinstance(v,str) for k,v in invocation.items()
                    if k not in ("uid","argv")) or
                invocation["argv"] is not None and (type(invocation["argv"]) is not list or
                    any(type(a) is not str for a in invocation["argv"]))):
            raise ValueError("invalid bound Native invocation envelope")
    project = Path(project)
    if project.resolve(strict=True) != project:
        raise ValueError("Native receipt requires the canonical selected project")
    a = Attempt()
    a.stack = ExitStack()
    a.project, a.guard = project,guard
    def hold(fd):
        a.stack.callback(os.close,fd)
        return fd
    def directory(parent,leaf,mode):
        try:
            os.mkdir(leaf,mode,dir_fd=parent)
        except FileExistsError:
            pass
        else:
            os.fsync(parent)
        return hold(os.open(leaf,DIR,dir_fd=parent))
    try:
        a.proj = hold(os.open(project,DIR))
        a.out = directory(a.proj,"99-output-ztp",0o755)
        a.fd = directory(a.out,"load-records",0o700)
        a.check()
        records = []
        leftovers = []
        sequences = set()
        for name in os.listdir(a.fd):
            if re.fullmatch(r"\.lr-[0-9a-f]{32}\.tmp",name):
                st = os.stat(name,dir_fd=a.fd,follow_symlinks=False)
                if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != RECORD_UID
                        or stat.S_IMODE(st.st_mode) != 0o600 or st.st_size > LIMIT):
                    raise ValueError("unsafe Native receipt scratch")
                leftovers.append((name,st))
                continue
            match = ATTEMPT.fullmatch(name)
            if not match and name != SUCCESS:
                raise ValueError("unknown entry in Native receipts")
            row,_ = _read(a.fd,name)
            if (not isinstance(row,dict) or type(row.get("schema_version")) is not int or
                    row["schema_version"] != 1 or row.get("project") != project.name or
                    row.get("backend") != "native" or row.get("invoked_by") != "operator" or
                    row.get("phase") not in ("started","finished") or
                    (row["phase"] == "started" and row.get("result") is not None) or
                    (row["phase"] == "finished" and row.get("result") not in (
                        "committed_serving","committed_not_started","committed_then_failed","not_committed","abandoned")) or
                    not isinstance(row.get("attempt_id"),str) or not re.fullmatch("[0-9a-f]{32}",row["attempt_id"]) or
                    type(row.get("sequence")) is not int or row["sequence"] < 1):
                raise ValueError("invalid Native receipt schema or project")
            if match:
                if row["attempt_id"] != match[1] or row["sequence"] in sequences:
                    raise ValueError("ambiguous Native receipt identity")
                sequences.add(row["sequence"])
                records.append((row["sequence"],name,row))
            elif row["phase"] != "finished" or row.get("result") != "committed_serving":
                raise ValueError("invalid previous Native serving receipt")
        for name,st in leftovers:
            a.check()
            if not os.path.samestat(st,os.stat(name,dir_fd=a.fd,follow_symlinks=False)):
                raise ValueError("rebound Native receipt scratch")
            os.unlink(name,dir_fd=a.fd)
            os.fsync(a.fd)
        for _,name,row in records:
            if row["phase"] == "started":
                pending = False
                try:
                    roll = os.open("rollback-receipts",DIR,dir_fd=a.out)
                except FileNotFoundError:
                    pass
                else:
                    try:
                        pending = any(re.fullmatch(r"[0-9a-f]{20}\.restore-pending",n) for n in os.listdir(roll))
                    finally:
                        os.close(roll)
                a.put(name,dict(row,phase="finished",result="abandoned",finished_at=_now(),restore_pending=pending))
        aid = secrets.token_hex(16)
        a.name = "attempt-"+aid+".json"
        if any(n == a.name for _,n,_ in records):
            raise ValueError("Native attempt id collision")
        a.started = dict(schema_version=1,attempt_id=aid,project=project.name,backend="native",invoked_by="operator",
                         phase="started",result=None,release_id=None,release_manifest_sha256=None,selector_target=None,
                         started_at=_now(),sequence=max(sequences, default=0)+1,invocation=invocation,effective=effective)
        a.put(a.name,a.started)
        for _,name,_ in sorted(records)[:-19]:
            a.check()
            os.unlink(name,dir_fd=a.fd)
            os.fsync(a.fd)
        return a
    except BaseException:
        a.stack.close()
        raise
