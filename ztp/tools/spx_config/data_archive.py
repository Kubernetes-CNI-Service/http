"""Portable, checked backups of a stopped Web data directory.

Use ``python -m spx_config.data_archive --help``. A dash streams to stdout/stdin,
so Docker volumes need no host bind mounts or root permission changes.
"""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import sqlite3
import sys
import tarfile
import tempfile

from .baselines import BASELINES

MANIFEST = '_spx_backup.json'


def snapshot(root):
    files = {}
    for file in sorted(root.rglob('*')):
        if file.is_symlink():
            raise ValueError('备份不接受符号链接：' + str(file))
        if file.is_file():
            stat = file.stat()
            # Opening a WAL database read-only may create reader bookkeeping.
            # Ignore only SHM and empty WAL files; committed WAL changes remain observable.
            if file.name.endswith(('.sqlite3-shm', '.sqlite3-wal')):
                database = file.with_name(file.name.rsplit('-', 1)[0])
                if database.is_file() and (file.name.endswith('-shm') or stat.st_size == 0):
                    continue
            files[file.relative_to(root).as_posix()] = (stat.st_size, stat.st_mtime_ns)
        elif not file.is_dir():
            raise ValueError('备份不接受特殊文件：' + str(file))
    return files


def digest(file):
    result = hashlib.sha256()
    with file.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            result.update(chunk)
    return result.hexdigest()


def backup(source, output, baseline_dir=None):
    source = Path(source).resolve()
    if not (source / 'clusters.sqlite3').is_file():
        raise ValueError('源目录缺少 clusters.sqlite3')
    before = snapshot(source)
    for metadata in (source / 'jobs').glob('*/job.json'):
        if json.loads(metadata.read_text())['status'] in ('queued', 'running'):
            raise ValueError('存在未完成任务；请先停止服务并等待当前任务结束')
    for metadata in (source / 'air').glob('*/task.json'):
        if json.loads(metadata.read_text())['status'] in (
                'queued','checking','creating','starting','booting','connecting','applying','verifying'):
            raise ValueError('存在未完成 AIR 任务；请先停止服务')
    if MANIFEST in before:
        raise ValueError('源目录含保留的备份清单名称')
    destination = None if output == '-' else Path(output).resolve()
    if destination:
        if destination == source or source in destination.parents:
            raise ValueError('备份文件必须放在数据目录以外')
        destination.parent.mkdir(parents=True, exist_ok=True)
    # SQLite backup includes committed WAL content without copying an open DB file.
    with tempfile.TemporaryDirectory() as temporary:
        databases = {p.relative_to(source).as_posix(): p for p in source.rglob('*.sqlite3')}
        excluded = {name + suffix for name in databases for suffix in ('', '-wal', '-shm')}
        files = {name: source / name for name in before if name not in excluded}
        for name, original in databases.items():
            database = Path(temporary) / name
            database.parent.mkdir(parents=True, exist_ok=True)
            connection = sqlite3.connect(original.as_uri() + '?mode=ro', uri=True)
            copy = sqlite3.connect(str(database))
            try:
                connection.backup(copy)
                copy.execute('PRAGMA journal_mode=DELETE')
            finally:
                copy.close()
                connection.close()
            files[name] = database
        if baseline_dir:
            for _, relative in BASELINES.values():
                file = Path(baseline_dir) / relative
                if file.is_symlink():
                    raise ValueError('基线不接受符号链接')
                if file.is_file():
                    files.setdefault('baseline/' + relative, file)
        stream = destination.open('xb') if destination else sys.stdout.buffer
        if destination:
            os.chmod(destination, 0o600)
        try:
            hashes = {}
            with tarfile.open(fileobj=stream, mode='w|gz') as archive:
                for name, file in sorted(files.items()):
                    hashes[name] = digest(file)
                    archive.add(file, arcname=name, recursive=False)
                if before != snapshot(source):
                    raise ValueError('备份期间数据发生变化；请停止服务后重新备份')
                manifest = json.dumps({'format': 1, 'sha256': hashes}, sort_keys=True).encode()
                entry = tarfile.TarInfo(MANIFEST)
                entry.size = len(manifest)
                archive.addfile(entry, io.BytesIO(manifest))
        except BaseException:
            if destination:
                stream.close()
                destination.unlink(missing_ok=True)
            raise
        finally:
            if destination:
                stream.close()


def restore(archive_path, target):
    target = Path(target).resolve()
    target.mkdir(parents=True, exist_ok=True)
    if any(target.iterdir()):
        raise ValueError('恢复目标必须为空；不会覆盖已有集群或历史')
    stream = sys.stdin.buffer if archive_path == '-' else Path(archive_path).open('rb')
    try:
        with tempfile.TemporaryDirectory(prefix='.restore-', dir=target) as temporary:
            stage = Path(temporary)
            names = set()
            with tarfile.open(fileobj=stream, mode='r|*') as archive:
                for entry in archive:
                    path = PurePosixPath(entry.name)
                    if (path.is_absolute() or '..' in path.parts or '\\' in entry.name
                            or entry.name in names or not entry.isfile()
                            or str(path) != entry.name):
                        raise ValueError('备份含不安全或重复的文件路径：' + entry.name)
                    names.add(entry.name)
                    destination = stage / entry.name
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    with archive.extractfile(entry) as content, destination.open('xb') as file:
                        os.chmod(destination, 0o600)
                        shutil.copyfileobj(content, file, 1024 * 1024)
            manifest = json.loads((stage / MANIFEST).read_text())
            if manifest.get('format') != 1 or set(manifest['sha256']) != names - {MANIFEST}:
                raise ValueError('备份清单不完整或格式不支持')
            for name, expected in manifest['sha256'].items():
                if digest(stage / name) != expected:
                    raise ValueError('备份校验失败：' + name)
            if not (stage / 'clusters.sqlite3').is_file():
                raise ValueError('备份缺少数据库')
            for database in stage.rglob('*.sqlite3'):
                connection = sqlite3.connect(database.as_uri() + '?mode=ro', uri=True)
                try:
                    if connection.execute('PRAGMA integrity_check').fetchone()[0] != 'ok':
                        raise ValueError('备份数据库完整性校验失败')
                finally:
                    connection.close()
            if (stage / 'access').is_dir():
                os.chmod(stage / 'access', 0o700)
            (stage / MANIFEST).unlink()
            if any(file != stage for file in target.iterdir()):
                raise ValueError('恢复期间目标被其他进程修改，请停止服务')
            for file in stage.iterdir():
                file.rename(target / file.name)
    finally:
        if archive_path != '-':
            stream.close()


def main():
    parser = argparse.ArgumentParser(description='备份/恢复已停止服务的 SPX 数据目录')
    commands = parser.add_subparsers(dest='command', required=True)
    save = commands.add_parser('backup')
    save.add_argument('source')
    save.add_argument('output', help='新建归档文件；- 表示标准输出')
    save.add_argument('--baseline-dir')
    load = commands.add_parser('restore')
    load.add_argument('archive', help='归档文件；- 表示标准输入')
    load.add_argument('target', help='空数据目录')
    args = parser.parse_args()
    try:
        if args.command == 'backup':
            backup(args.source, args.output, args.baseline_dir)
        else:
            restore(args.archive, args.target)
    except (OSError, ValueError, KeyError, sqlite3.Error, tarfile.TarError) as error:
        parser.exit(1, str(error) + '\n')


if __name__ == '__main__':
    main()
