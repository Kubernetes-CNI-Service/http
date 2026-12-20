#!/usr/bin/env python3
"""Show Native load record availability without holding a lock during reads."""
import argparse
import errno
import fcntl
import hashlib
import json
import os
import re
import stat
import sys
from pathlib import Path

# The standalone CLI must not create a tools/__pycache__ on the deployed tree.
# runpy callers need the same sibling imports as direct execution.
_REAL_SYS = sys
_tools = str(Path(__file__).resolve().parent)
_saved_bytecode = sys.dont_write_bytecode
sys.dont_write_bytecode = True
sys.path.insert(0, _tools)
try:
    import deployment_lock
    from project_pointer import active_project_dir
finally:
    sys.path.pop(0)
    sys.dont_write_bytecode = _saved_bytecode

RECORD_UID = 0


def _unique(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError("duplicate key")
        value[key] = item
    return value


def _identity(st):
    return st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_nlink, st.st_size, st.st_ctime_ns


def _read_bound(directory, name, limit, *, private=False):
    named = os.stat(name, dir_fd=directory, follow_symlinks=False)
    if not stat.S_ISREG(named.st_mode) or named.st_nlink != 1 or named.st_size > limit:
        raise ValueError("invalid file")
    if private and (named.st_uid != RECORD_UID or stat.S_IMODE(named.st_mode) != 0o600):
        raise ValueError("invalid record owner or mode")
    fd = os.open(name, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    with os.fdopen(fd, "rb") as stream:
        if _identity(os.fstat(stream.fileno())) != _identity(named):
            raise ValueError("replaced file")
        raw = stream.read(limit + 1)
        if (len(raw) != named.st_size or
                _identity(os.stat(name, dir_fd=directory, follow_symlinks=False)) != _identity(named)):
            raise ValueError("changed file")
    return raw, _identity(named)


def _source_batch(record):
    effective = record.get("effective")
    batch = effective.get("import_source_timestamp") if isinstance(effective, dict) else None
    if batch is not None and (not isinstance(batch, str) or not re.fullmatch(r"[0-9]{8}_[0-9]{6}", batch)):
        raise ValueError("invalid import source batch")
    return batch


def _latest_attempt(store, project):
    """Only the writer's sequence orders attempts. Never display recorded argv."""
    results = {}
    for name in os.listdir(store):
        match = re.fullmatch(r"attempt-([0-9a-f]{32})\.json", name)
        if not match:
            continue
        raw, _ = _read_bound(store, name, 64*1024, private=True)
        row = json.loads(raw, object_pairs_hook=_unique)
        if (not isinstance(row, dict) or type(row.get("schema_version")) is not int
                or row["schema_version"] != 1 or row.get("backend") != "native"
                or row.get("project") != project.name or row.get("invoked_by") != "operator"
                or row.get("attempt_id") != match[1] or type(row.get("sequence")) is not int
                or row["sequence"] < 1 or row["sequence"] in results):
            raise ValueError("unbound Native attempt")
        phase, result = row.get("phase"), row.get("result")
        if phase == "started" and result is None:
            result = "started"
        elif phase != "finished" or result not in (
                "committed_serving", "committed_not_started", "committed_then_failed",
                "not_committed", "abandoned"):
            raise ValueError("unknown Native attempt outcome")
        results[row["sequence"]] = result, _source_batch(row)
    return results[max(results)] if results else (None, None)


def _check_current(root, project, output, store):
    st = os.fstat(store)
    if st.st_uid != RECORD_UID or stat.S_IMODE(st.st_mode) != 0o700:
        raise ValueError("invalid store owner or mode")
    code, state, message, *details = _check_success(root, project, output, store)
    fields = details[0] if details else {}
    if state in ("matched", "missing", "mismatch"):
        latest, batch = _latest_attempt(store, project)
        if latest == "committed_then_failed":
            message += " 最近一次 load 已提交，但后续步骤失败；不可盲目重跑。"
        elif latest == "committed_not_started":
            message += " 最近一次 load 已提交，但未启动服务。"
        if latest:
            fields["latest_attempt_result"] = latest
        if batch:
            fields["latest_attempt_import_source_timestamp"] = batch
    return code, state, message, fields


def _check_success(root, project, output, store):
    try:
        raw, record_stat = _read_bound(store, "current_success.json", 64*1024, private=True)
    except FileNotFoundError:
        # The writer may have attempts but never have committed a serving release.
        with os.scandir(store) as entries:
            if all(re.fullmatch(r"attempt-[0-9a-f]{32}\.json", row.name) for row in entries):
                return 3, "missing", "没有当前成功的 Native load 回执。"
        return 4, "unverified", "记录目录含未识别的条目；不能确定当前成功回执。"
    record = json.loads(raw, object_pairs_hook=_unique)
    if not isinstance(record, dict):
        raise ValueError("invalid record")
    if record.get("backend") == "docker":
        return 4, "unsupported", "本版本的读端不支持 Docker 回执。"
    rid = record.get("release_id")
    if (type(record.get("schema_version")) is not int or record["schema_version"] != 1 or
            record.get("backend") != "native" or record.get("project") != project.name or
            record.get("phase") != "finished" or record.get("result") != "committed_serving" or
            record.get("invoked_by") != "operator" or
            not isinstance(record.get("attempt_id"), str) or not re.fullmatch("[0-9a-f]{32}", record["attempt_id"]) or
            not isinstance(rid, str) or not re.fullmatch("[0-9a-f]{20}", rid)):
        raise ValueError("unbound receipt")
    target = "generations/" + rid
    if record.get("selector_target") != target:
        raise ValueError("invalid receipt selector")
    if os.readlink("current", dir_fd=output) != target:
        return 4, "mismatch", "当前选择器与已有成功回执不符；请先核对部署。"
    # Match the writer's flat committed parent, not a normalized/reserialized JSON.
    manifest, manifest_stat = _read_bound(output, "current-release.json", 32*1024*1024)
    if record.get("release_manifest_sha256") != hashlib.sha256(manifest).hexdigest():
        raise ValueError("current parent bytes differ")
    parent = json.loads(manifest, object_pairs_hook=_unique)
    if (not isinstance(parent, dict) or parent.get("schema_version") != 2
            or parent.get("project") != project.name or parent.get("release_id") != rid):
        raise ValueError("current release mismatch")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    gens = os.open("generations", flags, dir_fd=output)
    try:
        selected = os.open(rid, flags, dir_fd=gens)
        try:
            pinned, _ = _read_bound(selected, "current-release.json", 32*1024*1024)
            if pinned != manifest:
                raise ValueError("selected generation parent differs")
        finally:
            os.close(selected)
    finally:
        os.close(gens)
    # Native LOAD's _restore_pending_marker(project, selector_target).
    try:
        rollbacks = os.open("rollback-receipts", flags, dir_fd=output)
    except FileNotFoundError:
        pass
    else:
        try:
            try:
                os.stat(rid + ".restore-pending", dir_fd=rollbacks, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                return 4, "restore-pending", "当前发布仍待恢复；先人工核对上次 load，不重放旧调用。"
        finally:
            os.close(rollbacks)
    # Final observations are read-only: this is a historical identity match,
    # not a lock or a claim that services are currently available.
    if (os.readlink("current", dir_fd=output) != target or
            _identity(os.stat("current-release.json", dir_fd=output, follow_symlinks=False)) != manifest_stat or
            _identity(os.stat("current_success.json", dir_fd=store, follow_symlinks=False)) != record_stat or
            active_project_dir(root) != project):
        raise ValueError("activation changed")
    # Linux gets one short probe on entry, never a second acquisition. Darwin's
    # final observation is a query only. Neither is a lease over the record.
    if sys.platform != "linux" and _busy(root):
        return 5, "busy", "部署锁正被独占；等待本次部署结束后重查。"
    fields = {"project": project.name, "release_id": rid, "release_manifest_sha256": record["release_manifest_sha256"],
              "selector_target": target, "backend": "native", "result": "committed_serving"}
    batch = _source_batch(record)
    if batch:
        fields["import_source_timestamp"] = batch
    return 0, "matched", "当前成功的 Native load 回执与当前项目、发布摘要及选择器匹配。", fields


def _busy(root):
    path = root / ".deployment.lock"
    try:
        named = path.lstat()
    except FileNotFoundError:
        return False
    if not stat.S_ISREG(named.st_mode) or named.st_nlink != 1:
        raise ValueError("unsafe lock")
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        deployment_lock._validate_regular_fd(fd, path)
        if sys.platform == "linux":
            try:
                fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            except OSError as exc:
                if exc.errno in (errno.EWOULDBLOCK, errno.EAGAIN):
                    return True
                raise
            return False  # finally closes fd before any receipt I/O
        if sys.platform != "darwin":
            raise ValueError("lock query unavailable")
        lock_type, pid = deployment_lock._darwin_blocking_lock(fd)
        if lock_type == fcntl.F_UNLCK:
            return False
        if lock_type == fcntl.F_WRLCK and pid == -1:
            return True
        # Do not call an unrelated POSIX lock a running Native LOAD.
        raise ValueError("lock type not attributable")
    finally:
        os.close(fd)


def _inspect(root):
    if _busy(root):
        return 5, "busy", "部署锁正被独占；等待本次部署结束后重查。"
    day0 = root / "DAY0-Prepare"
    try:
        mode = day0.lstat().st_mode
    except FileNotFoundError:
        return 3, "missing", "没有已激活项目。"
    if not stat.S_ISDIR(mode):
        raise ValueError("unsafe project root")
    project = active_project_dir(root)
    if project is None:
        return 3, "missing", "没有已激活项目。"
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    project_fd = os.open(project, flags)
    try:
        try:
            output_fd = os.open("99-output-ztp", flags, dir_fd=project_fd)
        except FileNotFoundError:
            return 3, "missing", "未找到 Native load 回执。"
        try:
            try:
                record_fd = os.open("load-records", flags, dir_fd=output_fd)
            except FileNotFoundError:
                return 3, "missing", "未找到 Native load 回执。"
            try:
                return _check_current(root, project, output_fd, record_fd)
            finally:
                os.close(record_fd)
        finally:
            os.close(output_fd)
    finally:
        os.close(project_fd)


def _activate_exec_trace_quiet(argv, root):
    try:
        saved_bc = _REAL_SYS.dont_write_bytecode
        _REAL_SYS.dont_write_bytecode = True
        added = False
        if _tools not in _REAL_SYS.path:
            _REAL_SYS.path.insert(0, _tools)
            added = True
        try:
            import exec_trace as _exec_trace
            _exec_trace.activate_for_script_cli(__file__, argv, http_root=root)
        finally:
            if added and _REAL_SYS.path and _REAL_SYS.path[0] == _tools:
                _REAL_SYS.path.pop(0)
            _REAL_SYS.dont_write_bytecode = saved_bc
    except Exception:
        pass


def main(argv=None, *, http_root=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    show = parser.add_subparsers(dest="command", required=True).add_parser("show", allow_abbrev=False)
    show.add_argument("--json", action="store_true", help="以 JSON 格式输出最近一次 Native load 回执")
    args = parser.parse_args(argv)
    root = Path(http_root) if http_root is not None else Path(__file__).resolve().parents[1]
    _activate_exec_trace_quiet(argv, root)
    fields = {}
    try:
        code, state, message, *evidence = _inspect(root)
        if evidence:
            fields = evidence[0]
    except PermissionError:
        code, state, message = 4, "permission-denied", "当前用户无权只读核验部署状态；请由已有读取权限的操作员核验。"
    except (ValueError, OSError, deployment_lock.DeploymentLockError):
        code, state, message = 4, "unverified", "不能可靠核验部署锁、激活项目或回执路径；不要据此重放。"
    note = "回执是历史记录，不证明服务或 monitor 当前在运行。"
    if args.json:
        print(json.dumps({"state": state, "message": message, "note": note, **fields}, ensure_ascii=True))
    else:
        identity = f' release={fields["release_id"]}' if "release_id" in fields else ""
        if "import_source_timestamp" in fields:
            identity += f' 成功回执导入批次={fields["import_source_timestamp"]}'
        if "latest_attempt_import_source_timestamp" in fields:
            identity += f' 最近尝试导入批次={fields["latest_attempt_import_source_timestamp"]}'
        print(f"{message}{identity} {note}")
    return code


if __name__ == "__main__":
    sys.exit(main(http_root=Path(__file__).resolve().parents[1]))
