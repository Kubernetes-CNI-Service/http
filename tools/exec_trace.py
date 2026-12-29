#!/usr/bin/env python3
"""Script Execution Blackbox & Re-Entrant Entrypoint Trace Engine (`v3.1.23 ET-1` / `ET-2`).

Pure standard-library implementation:
1. 3 modes (`off | light | verbose`) & 3-tier priority (`HTTP_TRACE` env >
   `<trace_dir>/.trace-mode` hot toggle > `01-global.yaml` `common.mgmt.execution-trace`),
   with explicit `off` at highest active tier always disabling writes.
2. 4-pool `0700`/`0600` layout (`metrics-30d.jsonl`, `sessions/`, `periodic/`, `crashes/`)
   with `200MB` (configurable) quota rotation (`periodic -> old sessions -> metrics head
   truncation -> oldest crashes`) that NEVER deletes directories held by active live writers.
3. Mandatory pre-disk streaming credential scrubber (`scrub_trace_text`, `scrub_argv`,
   `StreamingTraceScrubber`) with cross-chunk boundary buffering, zero `--credentials-fd`
   descriptor touch, and `[SCRUB-DROPPED]` fail-safe on unexpected scrubber errors.
4. 100% transparent terminal `TeeTextStream` (`.fileno()`, `.isatty()`, `.encoding`,
   `.buffer`, `.flush()`) and strict Fail-Open (`<= 1` `[TRACE-WARN]` line to `stderr`).
"""

from __future__ import annotations

import argparse
import atexit
from collections.abc import Callable, Iterable, Mapping, Sequence
from contextlib import contextmanager
from datetime import datetime, timezone
import errno
import fcntl
import hashlib
import importlib
import io
import json
import logging
import os
from pathlib import Path
import posixpath
import re
import resource
import shutil
import signal
import stat
import statistics
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import traceback
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import cli_args  # noqa: E402

TRACE_ENV_VAR = "HTTP_TRACE"
TRACE_SESSION_ENV = "HTTP_TRACE_SESSION_ID"
TRACE_ACTIVE_DIR_ENV = "HTTP_TRACE_ACTIVE_DIR"
TRACE_NO_PROJECT_DIR_ENV = "HTTP_TRACE_NO_PROJECT_DIR"

DEFAULT_MAX_MB = 200
MIN_MAX_MB = 10
MAX_MAX_MB = 2048
MAX_SESSIONS_KEEP = 30
MAX_PERIODIC_KEEP = 8
MAX_CRASHES_KEEP = 20

SCRUB_DROPPED_MARKER = "[SCRUB-DROPPED]"

# Constructed without static single-line PEM headers so public-tree scanners never misclassify source code.
_PEM_BEGIN_TAG = "-----" + "BEGIN"
_PEM_END_TAG = "-----" + "END"
_PEM_PRIVATE_BLOCK_RE = re.compile(
    _PEM_BEGIN_TAG
    + r"[ \t]+[^\r\n-]*?PRIVATE[ \t]+KEY-----[\s\S]*?"
    + _PEM_END_TAG
    + r"[ \t]+[^\r\n-]*?PRIVATE[ \t]+KEY-----"
)
_PEM_UNCLOSED_PRIVATE_RE = re.compile(
    _PEM_BEGIN_TAG + r"[ \t]+[^\r\n-]*?PRIVATE[ \t]+KEY-----[\s\S]*"
)

_JSON_DQUOTE_SECRET_RE = re.compile(
    r'(?i)("(?:private[_-]?key|password|passwd|passphrase|hashed[_-]?password|'
    r'client[_-]?secret|secret|(?:access[_-]?|refresh[_-]?|auth[_-]?)?token|'
    r'api[_-]?key)"\s*:\s*)"(?:\\.|[^"\\])*"'
)
_JSON_SQUOTE_SECRET_RE = re.compile(
    r"(?i)('(?:private[_-]?key|password|passwd|passphrase|hashed[_-]?password|"
    r"client[_-]?secret|secret|(?:access[_-]?|refresh[_-]?|auth[_-]?)?token|"
    r"api[_-]?key)'\s*:\s*)'(?:\\.|[^'\\])*'"
)
_URL_USERINFO_RE = re.compile(
    r"(?i)\b([a-z][a-z0-9+.-]*://)(?!<redacted:)([^\s/@\"'<>]+?)(?::([^\s@\"'<>]*))?@(?=[A-Za-z0-9\[])"
)
_CLI_SECRET_OPT_INLINE_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])"
    r"(--(?:(?:new-|login-|initial-|ib-|eth-|bmc-|ufm-|ipmi-|jump-|auth-|access-|client-)?"
    r"(?:password|passwd|pass|secret|token)|api-?key|private-key|passphrase))"
    r"([ \t]+|=)(?!<redacted:)(?:\"[^\"\r\n]*\"|'[^'\r\n]*'|[^\s,;\"']+)"
)
_LIST_REPR_SECRET_OPT_RE = re.compile(
    r"(?i)((['\"])--(?:(?:new-|login-|initial-|ib-|eth-|bmc-|ufm-|ipmi-|jump-|auth-|access-|client-)?"
    r"(?:password|passwd|pass|secret|token)|api-?key|private-key|passphrase)\2\s*,\s*)(['\"])(?!<redacted:)(?:\\.|(?!\3)[^\\\r\n])*\3"
)
_AUTH_HEADER_RE = re.compile(
    r"(?i)\b(authorization|proxy-authorization)(\s*[:=]\s*[\"']?)(?:bearer|basic|token)\s+(?!<redacted:)[^\s,;\"'}\]]+"
)
_BEARER_TOKEN_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])(bearer)(\s+)(?!<redacted:)[A-Za-z0-9._~+/=-]{6,}"
)
_KNOWN_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
    r"(?:AKIA|ASIA)[A-Z0-9]{16}|xox[baprs]-[A-Za-z0-9-]{16,}|glpat-[A-Za-z0-9_-]{16,}|"
    r"(?:sk|rk)_live_[A-Za-z0-9]{16,})"
)
_CRYPT_HASH_RE = re.compile(
    r"\$(?:1|2[abxy]?|5|6|y)\$[./A-Za-z0-9$=_-]{6,}"
)
_KV_SECRET_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_.-])"
    r"((?:password|passwd|pass|passphrase|hashed[_-]?password|eth[_-]?pass|bmc[_-]?pass|"
    r"ufm[_-]?pass|ipmi[_-]?pass|client[_-]?secret|secret|api[_-]?key|"
    r"(?:access[_-]?|refresh[_-]?|auth[_-]?)?token|private[_-]?key)\s*[:=]\s*)"
    r"(?!<redacted:)(?:\"[^\"\r\n]*\"|'[^'\r\n]*'|[^\s,;\]})\"']+)"
)
_DANGLING_SECRET_TAIL_RE = re.compile(
    r"(?i)(?:--(?:(?:new-|login-|initial-|ib-|eth-|bmc-|ufm-|ipmi-|jump-|auth-|access-|client-)?"
    r"(?:password|passwd|pass|secret|token)|api-?key|private-key|passphrase)|"
    r"\bbearer|\"?(?:private[_-]?key|password|passwd|client[_-]?secret|secret|api[_-]?key|token)\"?\s*[:=]?)\s*$"
)

_CLI_EXACT_SECRET_FLAGS = frozenset({
    "--password", "--pass", "--passwd", "--new-password", "--login-password",
    "--initial-password", "--ib-password", "--eth-pass", "--eth-password",
    "--bmc-pass", "--bmc-password", "--ufm-pass", "--ufm-password",
    "--ipmi-pass", "--ipmi-password", "--jump-pass", "--jump-password",
    "--token", "--auth-token", "--access-token", "--api-key", "--apikey",
    "--secret", "--client-secret", "--shared-key", "--private-key", "--passphrase",
})
_CLI_SAFE_NONSECRET_FLAGS = frozenset({
    "--credentials-fd", "--ask-factory-password", "--ib-initial-password-env",
    "--password-hardening", "--no-password",
})

_CREDENTIAL_FILENAME_PATTERNS = (
    "cre.json", "cre.json.*", "*.service-account.json",
    "*.key", "*.pem", "*.p12", "*.pfx", "*.jks", "*.keystore",
    "id_rsa*", "id_ed25519*", "id_ecdsa*", ".ssh", ".env", ".env.*",
    ".control-users.*", "*.htpasswd*",
)

_IPV4_ANON_RE = re.compile(r"(?<![0-9])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![0-9])")
_MAC_ANON_RE = re.compile(r"(?i)(?<![0-9a-f])(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}(?![0-9a-f])")

_ACTIVE_SESSION_DIRS: set[Path] = set()
_ACTIVE_SESSION_LOCK = threading.RLock()
_ACTIVE_SESSION: "TraceSession | None" = None
_ACTIVE_SESSION_PID: int | None = None

# Bytecode opcodes for normal frame return (`RETURN_VALUE` on 3.9+, plus `RETURN_CONST` on 3.12+),
# computed directly from compiled lambdas so zero extra stdlib modules need to be imported.
_NORMAL_RETURN_OPCODES: frozenset[int] = frozenset(
    {(lambda x: x).__code__.co_code[-2], (lambda: None).__code__.co_code[-2]}
)


def _normalize_system_exit_code(code: object) -> int:
    """Normalize `SystemExit.code` / `sys.exit` argument (`None->0`, `bool->int`, `int->code`, else `1`)."""
    if isinstance(code, SystemExit):
        code = code.code
    if code is None:
        return 0
    if isinstance(code, bool):
        return int(code)
    if isinstance(code, int):
        return int(code)
    return 1

HELP_EPILOG = """
示例：
  # 驻场免改 01-global.yaml 动态开启轻量或详细追踪（写入 0600 .trace-mode）
  python3 tools/exec_trace.py on --mode light
  python3 tools/exec_trace.py on --mode verbose -p <project>

  # 动态关闭运行追踪
  python3 tools/exec_trace.py off -p <project>

  # 查看当前有效开关来源、四池计数与脚本性能/异常汇总
  python3 tools/exec_trace.py status
  python3 tools/exec_trace.py report --json

  # 导出脱敏后的 0600 追踪包（不含 cre.json / *.key，支持 --anonymize 掩码主机名与 IP/MAC）
  python3 tools/exec_trace.py export --anonymize -p <project> -o /tmp/trace-bundle.tar.gz
"""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _utc_compact_ts() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def _peak_rss_kb() -> int:
    try:
        raw = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
        if sys.platform == "darwin":
            return max(0, raw // 1024)
        return max(0, raw)
    except Exception:
        return 0


def _detect_git_head(repo_root: Path) -> str:
    head_file = repo_root / ".git" / "HEAD"
    try:
        text = head_file.read_text(encoding="utf-8").strip()
        if text.startswith("ref: "):
            ref_rel = text[5:].strip()
            ref_path = repo_root / ".git" / ref_rel
            if ref_path.is_file():
                return ref_path.read_text(encoding="utf-8").strip()[:12]
            packed = repo_root / ".git" / "packed-refs"
            if packed.is_file():
                for line in packed.read_text(encoding="utf-8", errors="replace").splitlines():
                    if line.endswith(" " + ref_rel) and not line.startswith("#"):
                        return line.split(" ", 1)[0][:12]
        elif re.fullmatch(r"[0-9a-fA-F]{7,64}", text):
            return text[:12]
    except Exception:
        pass
    return "unknown"


def _is_credential_filename(name: str) -> bool:
    import fnmatch
    low = name.lower()
    return any(fnmatch.fnmatchcase(low, pat) for pat in _CREDENTIAL_FILENAME_PATTERNS)


def _is_cli_secret_flag(opt: str) -> bool:
    low = opt.strip().casefold()
    if not low.startswith("--") or low in _CLI_SAFE_NONSECRET_FLAGS:
        return False
    if low.endswith("-env") or low.endswith("-fd"):
        return False
    if low in _CLI_EXACT_SECRET_FLAGS:
        return True
    return any(tok in low for tok in ("password", "passwd", "secret", "token", "api-key", "apikey", "private-key", "passphrase"))


def _scrub_core(text: str) -> str:
    out = _PEM_PRIVATE_BLOCK_RE.sub("<redacted:private-key>", text)
    if _PEM_BEGIN_TAG in out:
        out = _PEM_UNCLOSED_PRIVATE_RE.sub("<redacted:private-key>", out)
    out = _JSON_DQUOTE_SECRET_RE.sub(r'\1"<redacted:secret>"', out)
    out = _JSON_SQUOTE_SECRET_RE.sub(r"\1'<redacted:secret>'", out)
    out = _LIST_REPR_SECRET_OPT_RE.sub(r"\1\3<redacted:secret>\3", out)
    out = _URL_USERINFO_RE.sub(r"\1<redacted:userinfo>@", out)
    out = _CLI_SECRET_OPT_INLINE_RE.sub(r"\1\2<redacted:secret>", out)
    out = _AUTH_HEADER_RE.sub(r"\1\2<redacted:authorization>", out)
    out = _BEARER_TOKEN_RE.sub(r"\1\2<redacted:token>", out)
    out = _KNOWN_TOKEN_RE.sub("<redacted:token>", out)
    out = _CRYPT_HASH_RE.sub("<redacted:password-hash>", out)
    out = _KV_SECRET_RE.sub(r"\1<redacted:secret>", out)
    return out


def _format_safe_exception_detail(error: BaseException | str | None) -> str:
    if error is None:
        return ""
    if isinstance(error, subprocess.TimeoutExpired):
        raw_cmd = error.cmd
        cmd_seq = raw_cmd if isinstance(raw_cmd, (list, tuple)) else ([str(raw_cmd)] if raw_cmd is not None else [])
        clean_cmd = scrub_argv(cmd_seq)
        return f"TimeoutExpired(cmd={clean_cmd!r}, timeout={error.timeout!r})"
    if isinstance(error, subprocess.CalledProcessError):
        raw_cmd = error.cmd
        cmd_seq = raw_cmd if isinstance(raw_cmd, (list, tuple)) else ([str(raw_cmd)] if raw_cmd is not None else [])
        clean_cmd = scrub_argv(cmd_seq)
        return f"CalledProcessError(returncode={error.returncode!r}, cmd={clean_cmd!r})"
    return scrub_trace_text(str(error))


def scrub_trace_text(
    text: object,
    *,
    _scrubber_hook: Callable[[str], str] | None = None,
) -> str:
    """Scrub secrets from trace text before any disk write; return `[SCRUB-DROPPED]` on internal error."""
    has_newline = False
    try:
        raw = text if isinstance(text, str) else str(text)
        has_newline = raw.endswith("\n")
        if _scrubber_hook is not None:
            raw = _scrubber_hook(raw)
        return _scrub_core(raw)
    except Exception:
        return SCRUB_DROPPED_MARKER + ("\n" if has_newline else "")


def scrub_argv(argv: Sequence[object] | None) -> list[str]:
    """Scrub CLI argv secrets without reading or touching `--credentials-fd` descriptors."""
    if argv is None:
        return []
    try:
        tokens = [str(item) for item in argv]
        result: list[str] = []
        idx = 0
        total = len(tokens)
        while idx < total:
            tok = tokens[idx]
            if tok == "--":
                result.append(tok)
                idx += 1
                continue
            if tok.startswith("--") and "=" in tok:
                opt, val = tok.split("=", 1)
                if opt.casefold() == "--credentials-fd":
                    # Never open or read the FD; record only the sanitized flag.
                    result.append(f"{opt}={val if val.isdigit() else '<fd>'}")
                    idx += 1
                    continue
                if _is_cli_secret_flag(opt):
                    result.append(f"{opt}=<redacted:secret>")
                    idx += 1
                    continue
            if tok.casefold() == "--credentials-fd":
                result.append(tok)
                if idx + 1 < total:
                    nxt = tokens[idx + 1]
                    result.append(nxt if nxt.isdigit() else "<fd>")
                    idx += 2
                    continue
                idx += 1
                continue
            if _is_cli_secret_flag(tok):
                result.append(tok)
                if idx + 1 < total:
                    result.append("<redacted:secret>")
                    idx += 2
                    continue
                idx += 1
                continue
            result.append(scrub_trace_text(tok))
            idx += 1
        return result
    except Exception:
        return [SCRUB_DROPPED_MARKER]


class StreamingTraceScrubber:
    """Cross-chunk boundary-buffering credential scrubber for streaming terminal/log writes."""

    def __init__(
        self,
        sink_fn: Callable[[str], None] | None = None,
        *,
        window_chars: int = 2048,
        tail_chars: int = 256,
        max_pem_hold_chars: int = 32768,
        max_line_hold_chars: int = 65536,
        scrubber_fn: Callable[[str], str] | None = None,
    ) -> None:
        self._chunks_fallback: list[str] = []
        self._sink: Callable[[str], None] = sink_fn if sink_fn is not None else self._chunks_fallback.append
        self._window_chars = max(64, int(window_chars))
        self._tail_chars = max(32, min(int(tail_chars), self._window_chars // 2))
        self._max_pem_hold_chars = max(4096, int(max_pem_hold_chars))
        self._max_line_hold_chars = max(4096, int(max_line_hold_chars))
        self._scrubber_fn = scrubber_fn
        self._pending = ""
        self._closed = False

    def _run_scrub(self, segment: str) -> str:
        has_nl = segment.endswith("\n")
        try:
            if self._scrubber_fn is not None:
                return self._scrubber_fn(segment)
            return _scrub_core(segment)
        except Exception:
            return SCRUB_DROPPED_MARKER + ("\n" if has_nl else "")

    def _has_unclosed_pem(self, buf: str) -> int:
        idx = buf.rfind(_PEM_BEGIN_TAG)
        if idx < 0:
            return -1
        end_idx = buf.find(_PEM_END_TAG, idx + len(_PEM_BEGIN_TAG))
        if end_idx >= 0:
            after_end = buf.find("-----", end_idx + len(_PEM_END_TAG))
            if after_end >= 0:
                return -1
        return idx

    def _find_pem_spans(self, buf: str) -> list[tuple[int, int]]:
        spans: list[tuple[int, int]] = []
        pos = 0
        while True:
            b_idx = buf.find(_PEM_BEGIN_TAG, pos)
            if b_idx < 0:
                break
            e_idx = buf.find(_PEM_END_TAG, b_idx + len(_PEM_BEGIN_TAG))
            if e_idx < 0:
                spans.append((b_idx, len(buf)))
                break
            close_dashes = buf.find("-----", e_idx + len(_PEM_END_TAG))
            if close_dashes < 0:
                spans.append((b_idx, len(buf)))
                break
            end_pos = close_dashes + 5
            spans.append((b_idx, end_pos))
            pos = end_pos
        return spans

    def _cut_splits_pem(self, cut_pos: int, spans: Sequence[tuple[int, int]]) -> int | None:
        for start, end in spans:
            if start < cut_pos < end:
                return start
        return None

    def write(self, chunk: str) -> None:
        if self._closed or not chunk:
            return
        try:
            text = chunk if isinstance(chunk, str) else str(chunk)
        except Exception:
            self._sink(SCRUB_DROPPED_MARKER + "\n")
            return

        self._pending += text
        pem_spans = self._find_pem_spans(self._pending)
        pem_pos = self._has_unclosed_pem(self._pending)
        if pem_pos >= 0:
            if len(self._pending) - pem_pos <= self._max_pem_hold_chars:
                safe_prefix_end = max(0, pem_pos - 128)
                nl = self._pending.rfind("\n", 0, safe_prefix_end)
                while nl >= 0:
                    split_start = self._cut_splits_pem(nl + 1, pem_spans)
                    if split_start is not None:
                        nl = self._pending.rfind("\n", 0, split_start)
                        continue
                    if _DANGLING_SECRET_TAIL_RE.search(self._pending[:nl].rstrip("\r\n")):
                        nl = self._pending.rfind("\n", 0, nl)
                        continue
                    break
                if nl >= 0:
                    emit = self._pending[: nl + 1]
                    self._pending = self._pending[nl + 1 :]
                    self._sink(self._run_scrub(emit))
                return
            # Unclosed PEM exceeded hold limit: scrub whole buffer (redacting unclosed PEM) and clear.
            flushed = self._run_scrub(self._pending)
            self._pending = ""
            self._sink(flushed)
            return

        if len(self._pending) <= self._window_chars:
            return

        limit = len(self._pending) - self._tail_chars
        nl_cut = self._pending.rfind("\n", 0, limit)
        while nl_cut >= 0:
            split_start = self._cut_splits_pem(nl_cut + 1, pem_spans)
            if split_start is not None:
                nl_cut = self._pending.rfind("\n", 0, split_start)
                continue
            if nl_cut > 0 and _DANGLING_SECRET_TAIL_RE.search(self._pending[:nl_cut].rstrip("\r\n")):
                nl_cut = self._pending.rfind("\n", 0, nl_cut)
                continue
            break

        if nl_cut >= 0:
            emit = self._pending[: nl_cut + 1]
            self._pending = self._pending[nl_cut + 1 :]
            self._sink(self._run_scrub(emit))
            return

        if len(self._pending) > self._max_line_hold_chars:
            ws_cut = -1
            for ch in (" ", "\t"):
                pos = self._pending.rfind(ch, 0, len(self._pending) - 512)
                if pos > ws_cut:
                    ws_cut = pos
            if ws_cut > 0 and not _DANGLING_SECRET_TAIL_RE.search(self._pending[:ws_cut]):
                emit = self._pending[: ws_cut + 1]
                self._pending = self._pending[ws_cut + 1 :]
                self._sink(self._run_scrub(emit))
            else:
                scrubbed_all = self._run_scrub(self._pending)
                if len(scrubbed_all) > 512:
                    self._sink(scrubbed_all[:-512])
                    self._pending = scrubbed_all[-512:]
                else:
                    self._sink(scrubbed_all)
                    self._pending = ""

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self._pending:
            rem = self._pending
            self._pending = ""
            self._sink(self._run_scrub(rem))

    def getvalue(self) -> str:
        return "".join(self._chunks_fallback)

    def __enter__(self) -> "StreamingTraceScrubber":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


class TeeTextStream:
    """Transparent terminal stream wrapper preserving `.fileno()`, `.isatty()`, `.encoding`, `.buffer`, `.flush()`."""

    def __init__(
        self,
        orig_stream: Any,
        mirror_fn: Callable[[str], None],
        *,
        on_mirror_error: Callable[[Exception], None] | None = None,
    ) -> None:
        self._orig = orig_stream
        self._mirror_fn = mirror_fn
        self._on_mirror_error = on_mirror_error
        self._mirror_disabled = False

    def write(self, data: str) -> int:
        ret = self._orig.write(data)
        if not self._mirror_disabled and data:
            try:
                self._mirror_fn(data if isinstance(data, str) else str(data))
            except Exception as exc:
                self._mirror_disabled = True
                if self._on_mirror_error is not None:
                    self._on_mirror_error(exc)
        return ret

    def writelines(self, lines: Iterable[str]) -> None:
        for line in lines:
            self.write(line)

    def flush(self) -> None:
        self._orig.flush()

    def fileno(self) -> int:
        return self._orig.fileno()

    def isatty(self) -> bool:
        return self._orig.isatty()

    @property
    def encoding(self) -> str:
        return getattr(self._orig, "encoding", "utf-8")

    @property
    def errors(self) -> str | None:
        return getattr(self._orig, "errors", None)

    @property
    def buffer(self) -> Any:
        return self._orig.buffer

    @property
    def closed(self) -> bool:
        return getattr(self._orig, "closed", False)

    def readable(self) -> bool:
        return getattr(self._orig, "readable", lambda: False)()

    def writable(self) -> bool:
        return getattr(self._orig, "writable", lambda: True)()

    def seekable(self) -> bool:
        return getattr(self._orig, "seekable", lambda: False)()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._orig, name)


class _ScrubbedTraceLogHandler(logging.Handler):
    """Root logger DEBUG sidecar handler writing only to the trace console mirror (never terminal)."""

    def __init__(self, mirror_fn: Callable[[str], None], on_error: Callable[[Exception], None]) -> None:
        super().__init__(level=logging.DEBUG)
        self._mirror_fn = mirror_fn
        self._on_error = on_error
        self._disabled = False
        self.setFormatter(logging.Formatter("[%(asctime)s %(levelname)s %(name)s] %(message)s"))

    def emit(self, record: logging.LogRecord) -> None:
        if self._disabled:
            return
        try:
            msg = self.format(record)
            self._mirror_fn(msg + "\n")
        except Exception as exc:
            self._disabled = True
            self._on_error(exc)


def _validate_trace_dir_stdlib(raw_dir: str, http_root: Path) -> Path:
    try:
        pc = importlib.import_module("project_contract") if not __package__ else importlib.import_module(".project_contract", __package__)
        norm = pc.validate_execution_trace_dir(raw_dir, http_root=http_root)
        return Path(norm)
    except ImportError:
        pass

    text = str(raw_dir or "").strip()
    if not text.startswith("/") or text == "/" or "\\" in text or "\x00" in text:
        raise ValueError(f"invalid trace directory path: {raw_dir!r}")
    parts = [p for p in text.split("/") if p]
    if not parts or any(p in {".", ".."} for p in parts):
        raise ValueError(f"unsafe trace directory segments: {raw_dir!r}")
    norm_path = Path(posixpath.normpath("/" + "/".join(parts)))
    resolved_root = http_root.resolve(strict=False)
    for cand in (norm_path, norm_path.resolve(strict=False)):
        if cand == Path("/var/www") or Path("/var/www") in cand.parents:
            raise ValueError(f"trace directory overlaps /var/www: {raw_dir!r}")
        if cand == resolved_root or cand in resolved_root.parents:
            raise ValueError(f"trace directory overlaps repository root: {raw_dir!r}")
        if resolved_root in cand.parents:
            rel = cand.relative_to(resolved_root)
            if not (
                len(rel.parts) >= 3
                and rel.parts[0] == "DAY0-Prepare"
                and rel.parts[1] != "template"
                and not rel.parts[1].startswith(".")
                and rel.parts[2].startswith("99-output-trace")
            ):
                raise ValueError(f"trace directory inside repository source tree: {raw_dir!r}")
    return norm_path


def _parse_global_trace_policy_fallback(global_text: str, http_root: Path) -> dict[str, object]:
    """Stdlib-only indentation parser fallback when PyYAML is not yet installed on a bare host."""
    status = "disabled"
    mode = "light"
    trace_dir: str | None = None
    max_mb = DEFAULT_MAX_MB
    presence = "absent"

    lines = global_text.splitlines()
    in_block = False
    block_indent = -1
    for raw_line in lines:
        stripped_comment = raw_line.split("#", 1)[0].rstrip()
        if not stripped_comment.strip():
            continue
        indent = len(stripped_comment) - len(stripped_comment.lstrip(" "))
        tok = stripped_comment.strip()
        if not in_block:
            if tok == "execution-trace:":
                in_block = True
                presence = "explicit"
                block_indent = indent
            continue
        if indent <= block_indent:
            break
        if ":" not in tok:
            continue
        k, v = tok.split(":", 1)
        key = k.strip()
        val = v.strip().strip("'\"")
        if key == "status" and val in {"disabled", "enabled"}:
            status = val
        elif key == "mode" and val in {"light", "verbose"}:
            mode = val
        elif key == "max_mb" and val.isdigit():
            parsed_mb = int(val, 10)
            if MIN_MAX_MB <= parsed_mb <= MAX_MAX_MB:
                max_mb = parsed_mb
        elif key == "dir" and val:
            trace_dir = str(_validate_trace_dir_stdlib(val, http_root))

    return {
        "status": status,
        "presence": presence,
        "mode": mode,
        "dir": trace_dir,
        "max_mb": max_mb,
    }


def _load_tier3_global_policy(project_dir: Path | None, http_root: Path) -> dict[str, object]:
    default_pol: dict[str, object] = {
        "status": "disabled",
        "presence": "absent",
        "mode": "light",
        "dir": None,
        "max_mb": DEFAULT_MAX_MB,
    }
    if project_dir is None:
        return default_pol
    global_file = project_dir / "01-global.yaml"
    if not global_file.is_file():
        return default_pol
    text = global_file.read_text(encoding="utf-8")
    try:
        pc = importlib.import_module("project_contract") if not __package__ else importlib.import_module(".project_contract", __package__)
        doc = pc.safe_load_global_yaml(text)
        return pc.normalize_execution_trace_policy(doc, http_root=http_root)
    except ModuleNotFoundError:
        return _parse_global_trace_policy_fallback(text, http_root)


def _extract_cli_project_hint(argv: Sequence[str] | None) -> str | None:
    if not argv:
        return None
    tokens = list(argv)
    for idx, tok in enumerate(tokens):
        if tok == "--":
            break
        if tok in {"-p", "--project", "--project-dir"} and idx + 1 < len(tokens):
            val = tokens[idx + 1].strip()
            return val or None
        for prefix in ("--project=", "--project-dir="):
            if tok.startswith(prefix):
                val = tok[len(prefix) :].strip()
                return val or None
    return None


def _infer_http_root_from_caller(
    caller_file: str | os.PathLike[str] | None,
    http_root: str | os.PathLike[str] | None,
) -> Path:
    if http_root is not None:
        return Path(http_root).resolve()
    if caller_file is not None:
        try:
            resolved_caller = Path(caller_file).resolve(strict=False)
            for anc in (resolved_caller.parent, *resolved_caller.parents):
                if (anc / "DAY0-Prepare").is_dir():
                    return anc
        except OSError:
            pass
    return REPO_ROOT.resolve()


def _resolve_project_dir_quiet(
    cli_project: str | os.PathLike[str] | None,
    caller_file: str | os.PathLike[str] | None,
    http_root: Path,
) -> Path | None:
    if cli_project is not None:
        p = Path(os.fspath(cli_project)).expanduser()
        if p.is_dir() and p.name != "template" and (p / "01-global.yaml").is_file():
            return p.resolve()
    try:
        pl = importlib.import_module("project_loader") if not __package__ else importlib.import_module(".project_loader", __package__)
        return pl.resolve_project_dir(cli_project=cli_project, caller_file=caller_file, http_root=http_root)
    except Exception:
        if cli_project is not None:
            cand = http_root / "DAY0-Prepare" / str(cli_project).strip()
            if cand.is_dir() and cand.name != "template":
                return cand.resolve()
        pointer = http_root / "DAY0-Prepare" / "activate-project"
        try:
            if pointer.is_symlink():
                target = pointer.resolve(strict=True)
                if target.is_dir() and target.name != "template":
                    return target
        except OSError:
            pass
        if caller_file is not None:
            try:
                sib_global = Path(caller_file).resolve(strict=False).parent / "01-global.yaml"
                if sib_global.is_symlink():
                    sib_proj = sib_global.resolve(strict=True).parent
                    if sib_proj.is_dir() and sib_proj.name != "template" and (sib_proj / "01-global.yaml").is_file():
                        return sib_proj
            except OSError:
                pass
        inherited_dir_raw = os.environ.get(TRACE_ACTIVE_DIR_ENV, "").strip()
        if inherited_dir_raw:
            try:
                inh_parent = Path(inherited_dir_raw).resolve(strict=False).parent
                if inh_parent.is_dir() and inh_parent.name != "template" and (inh_parent / "01-global.yaml").is_file():
                    return inh_parent
            except OSError:
                pass
    return None


def _read_trace_mode_file(trace_dir: Path) -> str | None:
    mode_file = trace_dir / ".trace-mode"
    try:
        st = mode_file.lstat()
        if not stat.S_ISREG(st.st_mode):
            return None
        raw = mode_file.read_text(encoding="utf-8").strip()
    except OSError:
        return None
    if not raw:
        return None
    if raw.startswith("{"):
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                raw = str(parsed.get("mode") or "").strip()
        except ValueError:
            return None
    lowered = raw.casefold()
    if lowered in {"off", "0", "disabled"}:
        return "off"
    if lowered in {"light", "1"}:
        return "light"
    if lowered == "verbose":
        return "verbose"
    return None


def _parse_env_trace_mode(raw_env: str | None) -> str | None:
    if raw_env is None:
        return None
    cleaned = raw_env.strip().casefold()
    if not cleaned:
        return None
    if cleaned in {"0", "off"}:
        return "off"
    if cleaned in {"1", "light"}:
        return "light"
    if cleaned == "verbose":
        return "verbose"
    raise ValueError(f"unsupported {TRACE_ENV_VAR}={raw_env!r} (expected off|light|verbose|0|1)")


def resolve_trace_policy(
    *,
    project_dir: str | os.PathLike[str] | None = None,
    cli_project: str | os.PathLike[str] | None = None,
    caller_file: str | os.PathLike[str] | None = None,
    http_root: str | os.PathLike[str] | None = None,
) -> dict[str, object]:
    """Resolve effective trace mode (`off|light|verbose`), `source`, `trace_dir`, and `max_mb`."""
    root = _infer_http_root_from_caller(caller_file, http_root)
    resolved_proj = (
        Path(project_dir).resolve()
        if project_dir is not None
        else _resolve_project_dir_quiet(cli_project, caller_file, root)
    )

    tier3 = _load_tier3_global_policy(resolved_proj, root)
    max_mb = int(tier3.get("max_mb") or DEFAULT_MAX_MB)

    inherited_dir_raw = os.environ.get(TRACE_ACTIVE_DIR_ENV, "").strip()
    if tier3.get("dir"):
        trace_dir = _validate_trace_dir_stdlib(str(tier3["dir"]), root)
    elif resolved_proj is not None:
        trace_dir = _validate_trace_dir_stdlib(str(resolved_proj / "99-output-trace"), root)
    elif inherited_dir_raw:
        trace_dir = _validate_trace_dir_stdlib(inherited_dir_raw, root)
    else:
        custom_no_proj = os.environ.get(TRACE_NO_PROJECT_DIR_ENV, "").strip()
        if custom_no_proj:
            trace_dir = _validate_trace_dir_stdlib(custom_no_proj, root)
        else:
            trace_dir = Path(f"/var/tmp/http-trace-{os.geteuid()}")

    # Tier 1: HTTP_TRACE environment variable (highest priority; explicit off/0 always disables).
    env_mode = _parse_env_trace_mode(os.environ.get(TRACE_ENV_VAR))
    if env_mode is not None:
        return {
            "mode": env_mode,
            "source": "env",
            "trace_dir": trace_dir,
            "max_mb": max_mb,
            "project_dir": resolved_proj,
            "tier3_status": tier3["status"],
        }

    # Tier 2: Dynamic hot-toggle `<trace_dir>/.trace-mode`.
    t2_mode = _read_trace_mode_file(trace_dir)
    if t2_mode is not None:
        return {
            "mode": t2_mode,
            "source": "trace_mode",
            "trace_dir": trace_dir,
            "max_mb": max_mb,
            "project_dir": resolved_proj,
            "tier3_status": tier3["status"],
        }

    # Tier 3: Persistent `01-global.yaml` `common.mgmt.execution-trace`.
    if tier3.get("status") == "enabled":
        return {
            "mode": str(tier3.get("mode") or "light"),
            "source": "global_yaml",
            "trace_dir": trace_dir,
            "max_mb": max_mb,
            "project_dir": resolved_proj,
            "tier3_status": "enabled",
        }

    return {
        "mode": "off",
        "source": "default",
        "trace_dir": trace_dir,
        "max_mb": max_mb,
        "project_dir": resolved_proj,
        "tier3_status": "disabled",
    }


def _resolve_trace_owner_ids(path: Path) -> tuple[int, int] | None:
    """When running as root inside an operator-owned `<project>/99-output-trace`, return `(uid, gid)`."""
    if os.geteuid() != 0:
        return None
    cur = Path(path)
    for anc in (cur, *cur.parents):
        if anc.name == "99-output-trace":
            proj = anc.parent
            try:
                pst = proj.lstat()
            except OSError:
                return None
            if stat.S_ISDIR(pst.st_mode) and pst.st_uid != 0:
                return (pst.st_uid, pst.st_gid)
            return None
    return None


def _maybe_fchown_trace_fd(fd: int, path: Path) -> None:
    owner = _resolve_trace_owner_ids(path)
    if owner is not None:
        try:
            os.fchown(fd, owner[0], owner[1])
        except OSError:
            pass


def _maybe_chown_trace_dir(path: Path) -> None:
    owner = _resolve_trace_owner_ids(path)
    if owner is not None:
        try:
            os.chown(path, owner[0], owner[1], follow_symlinks=False)
        except OSError:
            pass


def _ensure_private_dir(path: Path) -> None:
    if os.path.lexists(path):
        st = path.lstat()
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise OSError(errno.EINVAL, f"trace directory component is not a real directory: {path}")
        if stat.S_IMODE(st.st_mode) != 0o700 and (st.st_uid == os.geteuid() or os.geteuid() == 0):
            os.chmod(path, 0o700)
        _maybe_chown_trace_dir(path)
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.mkdir(path, 0o700)
    except FileExistsError:
        pass
    st = path.lstat()
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise OSError(errno.EINVAL, f"trace directory component is not a real directory: {path}")
    if st.st_uid == os.geteuid() or os.geteuid() == 0:
        os.chmod(path, 0o700)
    _maybe_chown_trace_dir(path)


def _ensure_trace_pools(trace_dir: Path) -> None:
    _ensure_private_dir(trace_dir)
    for pool in ("sessions", "periodic", "crashes"):
        _ensure_private_dir(trace_dir / pool)


def _atomic_write_0600(target: Path, payload: bytes) -> None:
    if os.path.lexists(target) and target.is_symlink():
        raise OSError(errno.ELOOP, f"refusing symlink target: {target}")
    _ensure_private_dir(target.parent)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent))
    try:
        os.fchmod(fd, 0o600)
        _maybe_fchown_trace_fd(fd, target)
        view = memoryview(payload)
        written = 0
        while written < len(view):
            written += os.write(fd, view[written:])
        os.close(fd)
        fd = -1
        os.replace(tmp_name, target)
    except Exception:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _append_0600_line(target: Path, line_bytes: bytes) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(target, flags, 0o600)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, f"metrics target is not regular: {target}")
        if (st.st_uid == os.geteuid() or os.geteuid() == 0) and stat.S_IMODE(st.st_mode) != 0o600:
            os.fchmod(fd, 0o600)
        _maybe_fchown_trace_fd(fd, target)
        os.write(fd, line_bytes)
    finally:
        os.close(fd)


@contextmanager
def _trace_mutex(trace_dir: Path):
    _ensure_private_dir(trace_dir)
    lock_path = trace_dir / ".trace.lock"
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(lock_path, flags, 0o600)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, f"unsafe trace lock file: {lock_path}")
        if (st.st_uid == os.geteuid() or os.geteuid() == 0) and stat.S_IMODE(st.st_mode) != 0o600:
            os.fchmod(fd, 0o600)
        _maybe_fchown_trace_fd(fd, lock_path)
        fcntl.flock(fd, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def _pid_is_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if pid == os.getpid():
        return True
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def _is_entry_live(entry_dir: Path) -> bool:
    """Return True when `entry_dir` is currently held by an active live trace writer."""
    try:
        resolved = entry_dir.resolve(strict=False)
    except OSError:
        resolved = entry_dir
    with _ACTIVE_SESSION_LOCK:
        if resolved in _ACTIVE_SESSION_DIRS:
            return True

    active_lock = entry_dir / ".active.lock"
    if not os.path.lexists(active_lock):
        return False
    flags = os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(active_lock, flags)
    except PermissionError:
        return True
    except OSError:
        return False

    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK, errno.EACCES):
                return True
            return True
        else:
            # Lock was acquirable; also check PID marker in case a same-process/unflocked live writer exists.
            try:
                raw = os.read(fd, 4096).decode("utf-8", errors="replace").strip()
                if raw:
                    meta = json.loads(raw)
                    pid = int(meta.get("pid") or 0)
                    if _pid_is_alive(pid):
                        return True
            except Exception:
                pass
            finally:
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                except OSError:
                    pass
            return False
    finally:
        os.close(fd)


def _tree_size_bytes(path: Path) -> int:
    try:
        st = path.lstat()
    except OSError:
        return 0
    if stat.S_ISLNK(st.st_mode):
        return 0
    if stat.S_ISREG(st.st_mode):
        return max(0, int(st.st_size))
    if not stat.S_ISDIR(st.st_mode):
        return 0
    total = 0
    stack = [path]
    while stack:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    try:
                        est = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    if stat.S_ISLNK(est.st_mode):
                        continue
                    if stat.S_ISDIR(est.st_mode):
                        stack.append(Path(entry.path))
                    elif stat.S_ISREG(est.st_mode):
                        total += max(0, int(est.st_size))
        except OSError:
            continue
    return total


def _pool_entries_sorted_oldest_first(pool_dir: Path) -> list[Path]:
    if not pool_dir.is_dir():
        return []
    items: list[tuple[str, float, Path]] = []
    try:
        with os.scandir(pool_dir) as it:
            for entry in it:
                try:
                    st = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                if stat.S_ISDIR(st.st_mode):
                    items.append((entry.name, st.st_mtime, Path(entry.path)))
    except OSError:
        return []
    items.sort(key=lambda t: (t[0], t[1]))
    return [t[2] for t in items]


def _truncate_metrics_head(metrics_path: Path, target_max_bytes: int) -> int:
    """Trim oldest lines from the head of `metrics-30d.jsonl`, keeping newest complete JSONL lines."""
    if not metrics_path.is_file():
        return 0
    raw = metrics_path.read_bytes()
    old_len = len(raw)
    budget = max(0, int(target_max_bytes))
    if old_len <= budget:
        return 0
    if budget == 0:
        _atomic_write_0600(metrics_path, b"")
        return old_len

    lines = raw.splitlines(keepends=True)
    kept_rev: list[bytes] = []
    acc = 0
    for line in reversed(lines):
        if acc + len(line) > budget:
            break
        kept_rev.append(line)
        acc += len(line)
    kept_bytes = b"".join(reversed(kept_rev))
    _atomic_write_0600(metrics_path, kept_bytes)
    return max(0, old_len - len(kept_bytes))


def enforce_trace_quota(
    trace_dir: str | os.PathLike[str],
    *,
    max_bytes: int | None = None,
    max_mb: int = DEFAULT_MAX_MB,
    max_sessions: int = MAX_SESSIONS_KEEP,
    max_periodic: int = MAX_PERIODIC_KEEP,
    max_crashes: int = MAX_CRASHES_KEEP,
) -> dict[str, int]:
    """Enforce pool count caps and total byte quota (`periodic -> sessions -> metrics -> crashes`).

    Active directories holding `.active.lock` (`flock` or live PID) are NEVER deleted.
    """
    tdir = Path(trace_dir)
    if not tdir.is_dir():
        return {"total_bytes": 0, "evicted_dirs": 0, "truncated_metrics_bytes": 0}

    quota_bytes = int(max_bytes) if max_bytes is not None else max(1, int(max_mb)) * 1024 * 1024
    evicted = 0
    truncated_metrics = 0

    with _trace_mutex(tdir):
        # Phase 1: Per-pool count retention caps (never evicting live entries; periodic never touches crashes).
        for pool_name, keep_limit in (
            ("periodic", max_periodic),
            ("sessions", max_sessions),
            ("crashes", max_crashes),
        ):
            entries = _pool_entries_sorted_oldest_first(tdir / pool_name)
            excess = len(entries) - max(0, int(keep_limit))
            if excess <= 0:
                continue
            for cand in entries:
                if excess <= 0:
                    break
                if _is_entry_live(cand):
                    continue
                shutil.rmtree(cand, ignore_errors=True)
                evicted += 1
                excess -= 1

        # Phase 2: Total byte quota across metrics-30d.jsonl, sessions/, periodic/, crashes/.
        metrics_file = tdir / "metrics-30d.jsonl"

        def _current_total() -> int:
            return (
                _tree_size_bytes(metrics_file)
                + _tree_size_bytes(tdir / "periodic")
                + _tree_size_bytes(tdir / "sessions")
                + _tree_size_bytes(tdir / "crashes")
            )

        total = _current_total()
        if total > quota_bytes:
            # Step 1: Evict `periodic/` oldest-first (skipping live writers).
            for cand in _pool_entries_sorted_oldest_first(tdir / "periodic"):
                if total <= quota_bytes:
                    break
                if _is_entry_live(cand):
                    continue
                sz = _tree_size_bytes(cand)
                shutil.rmtree(cand, ignore_errors=True)
                total = max(0, total - sz)
                evicted += 1

        if total > quota_bytes:
            # Step 2: Evict old `sessions/` oldest-first (NEVER deleting active live sessions!).
            for cand in _pool_entries_sorted_oldest_first(tdir / "sessions"):
                if total <= quota_bytes:
                    break
                if _is_entry_live(cand):
                    continue
                sz = _tree_size_bytes(cand)
                shutil.rmtree(cand, ignore_errors=True)
                total = max(0, total - sz)
                evicted += 1

        if total > quota_bytes and metrics_file.is_file():
            # Step 3: Truncate oldest lines from head of `metrics-30d.jsonl`.
            other_bytes = (
                _tree_size_bytes(tdir / "periodic")
                + _tree_size_bytes(tdir / "sessions")
                + _tree_size_bytes(tdir / "crashes")
            )
            allowed_metrics = max(0, quota_bytes - other_bytes)
            saved = _truncate_metrics_head(metrics_file, allowed_metrics)
            truncated_metrics += saved
            total = _current_total()

        if total > quota_bytes:
            # Step 4: Last resort only — evict oldest non-live `crashes/`.
            for cand in _pool_entries_sorted_oldest_first(tdir / "crashes"):
                if total <= quota_bytes:
                    break
                if _is_entry_live(cand):
                    continue
                sz = _tree_size_bytes(cand)
                shutil.rmtree(cand, ignore_errors=True)
                total = max(0, total - sz)
                evicted += 1

    return {
        "total_bytes": total,
        "evicted_dirs": evicted,
        "truncated_metrics_bytes": truncated_metrics,
    }


def _safe_script_slug(caller_file: str) -> str:
    stem = Path(caller_file).stem or "script"
    cleaned = re.sub(r"[^A-Za-z0-9_.-]+", "-", stem).strip("-")
    return (cleaned or "script")[:48]


def _is_periodic_script(caller_file: str) -> bool:
    name = Path(caller_file).name
    return (
        name in {"collector-cron.py", "post-collect.py"}
        or name.endswith("-worker.py")
        or name.endswith("_worker.py")
    )


def write_crash_snapshot(
    trace_dir: str | os.PathLike[str],
    *,
    entry_script: str,
    argv: Sequence[object] | None = None,
    session_id: str | None = None,
    kind: str = "exception",
    detail: str = "",
    rc: int = 1,
    console_tail: str | None = None,
    max_mb: int = DEFAULT_MAX_MB,
) -> Path | None:
    """Write a scrubbed `0600` crash snapshot under `<trace_dir>/crashes/`."""
    tdir = Path(trace_dir)
    _ensure_trace_pools(tdir)
    slug = _safe_script_slug(entry_script)
    rand = os.urandom(3).hex()
    crash_id = f"{_utc_compact_ts()}-{slug}-p{os.getpid()}-{rand}"
    crash_dir = tdir / "crashes" / crash_id
    _ensure_private_dir(crash_dir)

    resolved_crash = crash_dir.resolve(strict=False)
    with _ACTIVE_SESSION_LOCK:
        _ACTIVE_SESSION_DIRS.add(resolved_crash)
    try:
        payload = {
            "schema_version": 1,
            "crash_id": crash_id,
            "session_id": session_id,
            "ts": _utc_now_iso(),
            "entry_script": str(entry_script),
            "scrubbed_argv": scrub_argv(argv),
            "kind": str(kind),
            "rc": int(rc),
            "detail": scrub_trace_text(detail),
            "peak_rss_kb": _peak_rss_kb(),
        }
        _atomic_write_0600(
            crash_dir / "crash.json",
            (json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8"),
        )
        if console_tail:
            _atomic_write_0600(
                crash_dir / "console.log",
                scrub_trace_text(console_tail).encode("utf-8", errors="replace"),
            )
    finally:
        with _ACTIVE_SESSION_LOCK:
            _ACTIVE_SESSION_DIRS.discard(resolved_crash)

    enforce_trace_quota(tdir, max_mb=max_mb)
    return crash_dir


def _find_parent_session_dir(trace_dir: Path, parent_session_id: str) -> Path | None:
    if not parent_session_id or "/" in parent_session_id or ".." in parent_session_id:
        return None
    for pool in ("sessions", "periodic"):
        cand = trace_dir / pool / parent_session_id
        if cand.is_dir() and not cand.is_symlink():
            return cand
    return None


class TraceSession:
    """Active or no-op execution trace session (`ET-1` / `ET-2`)."""

    def __init__(
        self,
        *,
        mode: str,
        caller_file: str,
        argv: Sequence[object],
        trace_dir: Path | None = None,
        max_mb: int = DEFAULT_MAX_MB,
        periodic: bool = False,
        parent_id: str | None = None,
        stderr_stream: Any = None,
    ) -> None:
        self.mode = mode
        self.caller_file = str(caller_file)
        self.entry_script = Path(caller_file).name or str(caller_file)
        self.scrubbed_argv = scrub_argv(argv)
        self.trace_dir = trace_dir
        self.max_mb = max_mb
        self.periodic = periodic
        self.parent_id = parent_id
        self.session_id = ""
        self.session_dir: Path | None = None
        self.child_record_prefix: Path | None = None
        self.stages: list[dict[str, object]] = []
        self.subprocesses: list[dict[str, object]] = []
        self.rc: int = 0

        self._started_mono = time.monotonic()
        self._started_iso = _utc_now_iso()
        self._git_head = _detect_git_head(REPO_ROOT)
        self._stderr = stderr_stream if stderr_stream is not None else sys.stderr
        self._warned = False
        self._disabled = mode == "off"
        self._closed = mode == "off"
        self._lock_fd: int | None = None
        self._console_fd: int | None = None
        self._scrubber: StreamingTraceScrubber | None = None
        self._recent_console_tail: list[str] = []
        self._orig_stdout: Any = None
        self._orig_stderr: Any = None
        self._stdout_tee: TeeTextStream | None = None
        self._stderr_tee: TeeTextStream | None = None
        self._log_handler: _ScrubbedTraceLogHandler | None = None
        self._prev_root_level: int | None = None
        self._orig_excepthook: Any = None
        self._excepthook_fn: Any = None
        self._orig_sys_exit: Any = None
        self._sys_exit_hook: Any = None
        self._prev_sigterm: Any = None
        self._explicit_exit_code: int | None = None
        self._sys_exit_pending_code: int | None = None
        self._root_uncaught_exit_code: int | None = None
        self._hook_exit_code: int | None = None
        self._monitoring_tool_id: int | None = None
        self._monitored_root_code: Any = None
        self._prev_sys_trace: Any = None
        self._global_trace_hook: Any = None
        self._root_frame: Any = None
        self._prev_root_f_trace: Any = None
        self._root_trace_hook: Any = None

    def _fail_open(self, exc_or_reason: object) -> None:
        self._disabled = True
        if self._warned:
            return
        self._warned = True
        try:
            reason = str(exc_or_reason).splitlines()[0] if str(exc_or_reason) else "trace storage unavailable"
            safe_reason = scrub_trace_text(reason).replace("\n", " ").strip()[:200]
            target_err = self._orig_stderr if self._orig_stderr is not None else self._stderr
            if target_err is not None:
                target_err.write(f"[TRACE-WARN] execution trace disabled: {safe_reason}\n")
                target_err.flush()
        except Exception:
            pass

    @classmethod
    def noop(cls, caller_file: str = "", argv: Sequence[object] = ()) -> "TraceSession":
        return cls(mode="off", caller_file=caller_file, argv=argv)

    @classmethod
    def start(
        cls,
        *,
        caller_file: str,
        argv: Sequence[object],
        trace_dir: Path,
        mode: str,
        max_mb: int = DEFAULT_MAX_MB,
        periodic: bool = False,
        parent_id: str | None = None,
        install_process_hooks: bool = True,
        stderr_stream: Any = None,
    ) -> "TraceSession":
        if mode == "off":
            return cls.noop(caller_file=caller_file, argv=argv)

        sess = cls(
            mode=mode,
            caller_file=caller_file,
            argv=argv,
            trace_dir=trace_dir,
            max_mb=max_mb,
            periodic=periodic,
            parent_id=parent_id,
            stderr_stream=stderr_stream,
        )
        sess._initialize_storage(install_process_hooks=install_process_hooks)
        return sess

    def _write_console_sink(self, scrubbed_chunk: str) -> None:
        if self._disabled or not scrubbed_chunk:
            return
        self._recent_console_tail.append(scrubbed_chunk)
        if len(self._recent_console_tail) > 32:
            self._recent_console_tail = self._recent_console_tail[-32:]
        if self._console_fd is not None:
            data = scrubbed_chunk.encode("utf-8", errors="replace")
            view = memoryview(data)
            sent = 0
            while sent < len(view):
                sent += os.write(self._console_fd, view[sent:])

    def _initialize_storage(self, *, install_process_hooks: bool) -> None:
        assert self.trace_dir is not None
        try:
            _ensure_trace_pools(self.trace_dir)
            slug = _safe_script_slug(self.caller_file)
            rand = os.urandom(2).hex()
            self.session_id = f"{_utc_compact_ts()}-{slug}-p{os.getpid()}-{rand}"

            parent_dir = (
                _find_parent_session_dir(self.trace_dir, self.parent_id)
                if self.parent_id
                else None
            )

            if parent_dir is not None:
                children_dir = parent_dir / "children"
                _ensure_private_dir(children_dir)
                self.child_record_prefix = children_dir / self.session_id
                console_path = children_dir / f"{self.session_id}.log"
            else:
                pool = "periodic" if self.periodic else "sessions"
                sdir = self.trace_dir / pool / self.session_id
                _ensure_private_dir(sdir)
                _ensure_private_dir(sdir / "children")
                self.session_dir = sdir

                resolved_sdir = sdir.resolve(strict=False)
                with _ACTIVE_SESSION_LOCK:
                    _ACTIVE_SESSION_DIRS.add(resolved_sdir)

                lock_path = sdir / ".active.lock"
                lflags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
                lfd = os.open(lock_path, lflags, 0o600)
                os.fchmod(lfd, 0o600)
                _maybe_fchown_trace_fd(lfd, lock_path)
                fcntl.flock(lfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                os.ftruncate(lfd, 0)
                os.write(
                    lfd,
                    json.dumps({"pid": os.getpid(), "started_at": self._started_iso}).encode("utf-8"),
                )
                self._lock_fd = lfd
                console_path = sdir / "console.log"

            if self.mode == "verbose":
                cflags = (
                    os.O_WRONLY | os.O_CREAT | os.O_APPEND
                    | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
                )
                cfd = os.open(console_path, cflags, 0o600)
                os.fchmod(cfd, 0o600)
                _maybe_fchown_trace_fd(cfd, console_path)
                self._console_fd = cfd
                self._scrubber = StreamingTraceScrubber(self._write_console_sink)

                if install_process_hooks:
                    self._orig_stdout = sys.stdout
                    self._orig_stderr = sys.stderr
                    self._stdout_tee = TeeTextStream(
                        self._orig_stdout,
                        self.write_console,
                        on_mirror_error=self._fail_open,
                    )
                    self._stderr_tee = TeeTextStream(
                        self._orig_stderr,
                        self.write_console,
                        on_mirror_error=self._fail_open,
                    )
                    sys.stdout = self._stdout_tee  # type: ignore[assignment]
                    sys.stderr = self._stderr_tee  # type: ignore[assignment]

                    root_logger = logging.getLogger()
                    if root_logger.level > logging.DEBUG or root_logger.level == logging.NOTSET:
                        for existing_h in root_logger.handlers:
                            if existing_h.level == logging.NOTSET:
                                existing_h.setLevel(logging.INFO)
                        self._prev_root_level = root_logger.level
                        root_logger.setLevel(logging.DEBUG)
                    self._log_handler = _ScrubbedTraceLogHandler(self.write_console, self._fail_open)
                    root_logger.addHandler(self._log_handler)

            if install_process_hooks:
                if self.parent_id is None:
                    os.environ[TRACE_SESSION_ENV] = self.session_id
                    os.environ[TRACE_ACTIVE_DIR_ENV] = str(self.trace_dir)
                self._install_lifecycle_hooks()
        except Exception as exc:
            self._cleanup_handles_quiet()
            self._fail_open(exc)

    def record_exit_code(self, rc: object) -> int:
        """Normalize and record an explicit exit code on this session."""
        normalized = _normalize_system_exit_code(rc)
        if not self._closed:
            self._explicit_exit_code = normalized
            self.rc = normalized
        return normalized

    def _install_root_exit_tracker(self) -> None:
        """Capture top-level `raise SystemExit(...)` without child-call line tracing overhead."""
        try:
            root_frame: Any = sys._getframe()
            while root_frame.f_back is not None:
                root_frame = root_frame.f_back
        except Exception:
            return

        mon = getattr(sys, "monitoring", None)
        if mon is not None:
            try:
                chosen_tid: int | None = None
                for cand_tid in (3, 4, 2):
                    try:
                        mon.use_tool_id(cand_tid, "http_exec_trace")
                        chosen_tid = cand_tid
                        break
                    except ValueError:
                        continue
                if chosen_tid is not None:
                    root_code = root_frame.f_code

                    def _on_unwind(code: Any, _offset: int, exc: BaseException) -> Any:
                        if code is root_code:
                            if isinstance(exc, SystemExit):
                                self._root_uncaught_exit_code = _normalize_system_exit_code(exc)
                            elif isinstance(exc, KeyboardInterrupt):
                                self._root_uncaught_exit_code = 130
                            else:
                                self._root_uncaught_exit_code = 1
                        return None

                    def _on_return(code: Any, _offset: int, _retval: object) -> Any:
                        if code is root_code:
                            self._root_uncaught_exit_code = None
                            self._sys_exit_pending_code = None
                        return None

                    mon.register_callback(chosen_tid, mon.events.PY_UNWIND, _on_unwind)
                    mon.register_callback(chosen_tid, mon.events.PY_RETURN, _on_return)
                    mon.set_events(chosen_tid, mon.events.PY_UNWIND)
                    mon.set_local_events(chosen_tid, root_code, mon.events.PY_RETURN)
                    self._monitoring_tool_id = chosen_tid
                    self._monitored_root_code = root_code
                    return
            except Exception:
                if self._monitoring_tool_id is not None:
                    try:
                        mon.set_events(self._monitoring_tool_id, 0)
                        mon.free_tool_id(self._monitoring_tool_id)
                    except Exception:
                        pass
                    self._monitoring_tool_id = None
                    self._monitored_root_code = None

        try:
            prev_sys_trace = sys.gettrace()
            prev_root_trace = getattr(root_frame, "f_trace", None)

            def _root_trace(frame: Any, event: str, arg: Any) -> Any:
                if event == "exception":
                    exc_type = arg[0]
                    exc_val = arg[1]
                    if isinstance(exc_type, type) and issubclass(exc_type, SystemExit):
                        raw_code = exc_val.code if isinstance(exc_val, SystemExit) else exc_val
                        self._root_uncaught_exit_code = _normalize_system_exit_code(raw_code)
                    elif isinstance(exc_type, type) and issubclass(exc_type, KeyboardInterrupt):
                        self._root_uncaught_exit_code = 130
                    else:
                        self._root_uncaught_exit_code = 1
                elif event == "line":
                    if sys.exc_info()[1] is None:
                        self._root_uncaught_exit_code = None
                        self._sys_exit_pending_code = None
                elif event == "return":
                    lasti = getattr(frame, "f_lasti", -1)
                    co_bytes = frame.f_code.co_code
                    if 0 <= lasti < len(co_bytes) and co_bytes[lasti] in _NORMAL_RETURN_OPCODES:
                        self._root_uncaught_exit_code = None
                        self._sys_exit_pending_code = None
                if callable(prev_root_trace):
                    prev_root_trace(frame, event, arg)
                return _root_trace

            def _global_trace(frame: Any, event: str, arg: Any) -> Any:
                if frame is root_frame:
                    return _root_trace
                if callable(prev_sys_trace):
                    return prev_sys_trace(frame, event, arg)
                return None

            root_frame.f_trace_opcodes = False
            root_frame.f_trace_lines = True
            root_frame.f_trace = _root_trace
            sys.settrace(_global_trace)
            self._prev_sys_trace = prev_sys_trace
            self._global_trace_hook = _global_trace
            self._root_frame = root_frame
            self._prev_root_f_trace = prev_root_trace
            self._root_trace_hook = _root_trace
        except Exception:
            pass

    def _install_lifecycle_hooks(self) -> None:
        self._orig_sys_exit = sys.exit
        orig_exit = self._orig_sys_exit

        def _exit_wrapper(code: object = None) -> Any:
            try:
                self._sys_exit_pending_code = _normalize_system_exit_code(code)
            except Exception:
                pass
            return orig_exit(code)

        self._sys_exit_hook = _exit_wrapper
        sys.exit = _exit_wrapper  # type: ignore[assignment]

        self._orig_excepthook = sys.excepthook

        def _hook(exc_type: type[BaseException], exc_value: BaseException, exc_tb: Any) -> None:
            try:
                if issubclass(exc_type, SystemExit):
                    norm_rc = _normalize_system_exit_code(getattr(exc_value, "code", exc_value))
                    self._hook_exit_code = norm_rc
                    self.rc = norm_rc
                elif issubclass(exc_type, KeyboardInterrupt):
                    self._hook_exit_code = 130
                    self.rc = 130
                else:
                    self._hook_exit_code = 1
                    self.rc = 1
                    tb_text = "".join(traceback.format_exception(exc_type, exc_value, exc_tb))
                    kind = (
                        "subprocess_timeout"
                        if issubclass(exc_type, subprocess.TimeoutExpired)
                        else "exception"
                    )
                    if self.trace_dir is not None and not self._disabled:
                        write_crash_snapshot(
                            self.trace_dir,
                            entry_script=self.entry_script,
                            argv=self.scrubbed_argv,
                            session_id=self.session_id,
                            kind=kind,
                            detail=tb_text,
                            rc=1,
                            console_tail="".join(self._recent_console_tail),
                            max_mb=self.max_mb,
                        )
            except Exception as trace_exc:
                self._fail_open(trace_exc)
            if self._orig_excepthook is not None:
                self._orig_excepthook(exc_type, exc_value, exc_tb)

        self._excepthook_fn = _hook
        sys.excepthook = _hook
        self._install_root_exit_tracker()
        atexit.register(self.close)

        if threading.current_thread() is threading.main_thread():
            try:
                prev = signal.getsignal(signal.SIGTERM)
                self._prev_sigterm = prev

                def _on_sigterm(signum: int, frame: Any) -> None:
                    try:
                        self.rc = 128 + signum
                        if self.trace_dir is not None and not self._disabled:
                            write_crash_snapshot(
                                self.trace_dir,
                                entry_script=self.entry_script,
                                argv=self.scrubbed_argv,
                                session_id=self.session_id,
                                kind="signal",
                                detail=f"terminated by signal {signum} (SIGTERM)",
                                rc=128 + signum,
                                console_tail="".join(self._recent_console_tail),
                                max_mb=self.max_mb,
                            )
                        self.close(rc=128 + signum)
                    except Exception:
                        pass
                    if callable(prev):
                        prev(signum, frame)
                    else:
                        signal.signal(signum, signal.SIG_DFL)
                        os.kill(os.getpid(), signum)

                signal.signal(signal.SIGTERM, _on_sigterm)
            except Exception:
                pass

    def write_console(self, text: str) -> None:
        if self._disabled or self._closed or self._scrubber is None:
            return
        try:
            self._scrubber.write(text)
        except Exception as exc:
            self._fail_open(exc)

    @contextmanager
    def stage(self, name: str, **metadata: object):
        if self._disabled or self._closed:
            yield
            return
        st_mono = time.monotonic()
        st_iso = _utc_now_iso()
        status = "ok"
        err_type: str | None = None
        try:
            yield
        except BaseException as exc:
            if not isinstance(exc, SystemExit) or _normalize_system_exit_code(exc) != 0:
                status = "error"
                err_type = type(exc).__name__
            raise
        finally:
            try:
                rec: dict[str, object] = {
                    "name": scrub_trace_text(name),
                    "started_at": st_iso,
                    "elapsed_ms": max(0, int((time.monotonic() - st_mono) * 1000)),
                    "status": status,
                }
                if err_type is not None:
                    rec["error_type"] = err_type
                if metadata:
                    rec["meta"] = {str(k): scrub_trace_text(v) for k, v in metadata.items()}
                self.stages.append(rec)
            except Exception as trace_exc:
                self._fail_open(trace_exc)

    def record_subprocess(
        self,
        argv: Sequence[object],
        *,
        returncode: int | None = None,
        elapsed_ms: int | None = None,
        timed_out: bool = False,
        error: BaseException | str | None = None,
        name: str | None = None,
    ) -> None:
        if self._disabled or self._closed:
            return
        try:
            clean_cmd = scrub_argv(argv)
            is_timeout = bool(timed_out or isinstance(error, subprocess.TimeoutExpired))
            rec: dict[str, object] = {
                "ts": _utc_now_iso(),
                "name": scrub_trace_text(name) if name else (Path(clean_cmd[0]).name if clean_cmd else "subprocess"),
                "argv": clean_cmd,
                "returncode": returncode,
                "elapsed_ms": elapsed_ms,
                "timed_out": is_timeout,
            }
            safe_err_detail = _format_safe_exception_detail(error)
            if error is not None:
                rec["error"] = safe_err_detail
            self.subprocesses.append(rec)
            if is_timeout and self.trace_dir is not None:
                write_crash_snapshot(
                    self.trace_dir,
                    entry_script=self.entry_script,
                    argv=clean_cmd,
                    session_id=self.session_id,
                    kind="subprocess_timeout",
                    detail=f"Subprocess timed out: {' '.join(clean_cmd)}; {safe_err_detail}",
                    rc=124 if returncode is None else int(returncode),
                    console_tail="".join(self._recent_console_tail),
                    max_mb=self.max_mb,
                )
        except Exception as exc:
            self._fail_open(exc)

    def _cleanup_handles_quiet(self) -> None:
        if self._sys_exit_hook is not None and sys.exit is self._sys_exit_hook and self._orig_sys_exit is not None:
            sys.exit = self._orig_sys_exit
        self._sys_exit_hook = None
        if self._excepthook_fn is not None and sys.excepthook is self._excepthook_fn and self._orig_excepthook is not None:
            sys.excepthook = self._orig_excepthook
        self._excepthook_fn = None
        if self._monitoring_tool_id is not None:
            mon = getattr(sys, "monitoring", None)
            if mon is not None:
                try:
                    mon.set_events(self._monitoring_tool_id, 0)
                    if self._monitored_root_code is not None:
                        mon.set_local_events(self._monitoring_tool_id, self._monitored_root_code, 0)
                    mon.register_callback(self._monitoring_tool_id, mon.events.PY_UNWIND, None)
                    mon.register_callback(self._monitoring_tool_id, mon.events.PY_RETURN, None)
                    mon.free_tool_id(self._monitoring_tool_id)
                except Exception:
                    pass
            self._monitoring_tool_id = None
            self._monitored_root_code = None
        if self._global_trace_hook is not None:
            try:
                if sys.gettrace() is self._global_trace_hook:
                    sys.settrace(self._prev_sys_trace)
            except Exception:
                pass
            self._global_trace_hook = None
        if self._root_frame is not None:
            try:
                if getattr(self._root_frame, "f_trace", None) is self._root_trace_hook:
                    self._root_frame.f_trace = self._prev_root_f_trace
            except Exception:
                pass
            self._root_frame = None
            self._root_trace_hook = None
        if self._stdout_tee is not None and sys.stdout is self._stdout_tee and self._orig_stdout is not None:
            sys.stdout = self._orig_stdout
        if self._stderr_tee is not None and sys.stderr is self._stderr_tee and self._orig_stderr is not None:
            sys.stderr = self._orig_stderr
        if self._log_handler is not None:
            try:
                root_logger = logging.getLogger()
                root_logger.removeHandler(self._log_handler)
                if self._prev_root_level is not None:
                    root_logger.setLevel(self._prev_root_level)
            except Exception:
                pass
            self._log_handler = None
        if self._console_fd is not None:
            try:
                os.close(self._console_fd)
            except OSError:
                pass
            self._console_fd = None
        if self._lock_fd is not None:
            try:
                fcntl.flock(self._lock_fd, fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                os.close(self._lock_fd)
            except OSError:
                pass
            self._lock_fd = None
        if self.session_dir is not None:
            try:
                os.unlink(self.session_dir / ".active.lock")
            except OSError:
                pass
            with _ACTIVE_SESSION_LOCK:
                _ACTIVE_SESSION_DIRS.discard(self.session_dir.resolve(strict=False))

    def close(self, rc: int | None = None) -> None:
        if self._closed:
            return
        self._closed = True
        if rc is not None:
            self.rc = _normalize_system_exit_code(rc)
        elif self._hook_exit_code is not None:
            self.rc = self._hook_exit_code
        elif self._root_uncaught_exit_code is not None:
            self.rc = self._root_uncaught_exit_code
        elif self._sys_exit_pending_code is not None:
            self.rc = self._sys_exit_pending_code
        elif self._explicit_exit_code is not None:
            self.rc = self._explicit_exit_code

        try:
            if self._scrubber is not None and not self._disabled:
                self._scrubber.close()
        except Exception as exc:
            self._fail_open(exc)

        elapsed_ms = max(0, int((time.monotonic() - self._started_mono) * 1000))
        peak_rss = _peak_rss_kb()

        if not self._disabled and self.trace_dir is not None:
            try:
                attached_children: list[dict[str, object]] = []
                if self.session_dir is not None and (self.session_dir / "children").is_dir():
                    for child_json in sorted((self.session_dir / "children").glob("*.json")):
                        try:
                            attached_children.append(
                                json.loads(child_json.read_text(encoding="utf-8"))
                            )
                        except Exception:
                            continue

                summary_doc = {
                    "schema_version": 1,
                    "session_id": self.session_id,
                    "parent_id": self.parent_id,
                    "ts": self._started_iso,
                    "finished_at": _utc_now_iso(),
                    "git_head": self._git_head,
                    "entry_script": self.entry_script,
                    "caller_file": scrub_trace_text(self.caller_file),
                    "scrubbed_argv": self.scrubbed_argv,
                    "mode": self.mode,
                    "periodic": self.periodic,
                    "rc": self.rc,
                    "elapsed_ms": elapsed_ms,
                    "peak_rss_kb": peak_rss,
                    "stages": self.stages,
                    "subprocesses": self.subprocesses,
                    "children": attached_children,
                }
                encoded_summary = (
                    json.dumps(summary_doc, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
                ).encode("utf-8")

                if self.session_dir is not None:
                    _atomic_write_0600(self.session_dir / "session.json", encoded_summary)
                elif self.child_record_prefix is not None:
                    _atomic_write_0600(
                        self.child_record_prefix.with_suffix(".json"),
                        encoded_summary,
                    )

                metric_row = {
                    "ts": _utc_now_iso(),
                    "session_id": self.session_id,
                    "script": self.entry_script,
                    "parent_id": self.parent_id,
                    "rc": self.rc,
                    "elapsed_ms": elapsed_ms,
                    "rss_kb": peak_rss,
                    "mode": self.mode,
                }
                metric_bytes = (
                    json.dumps(metric_row, ensure_ascii=False, separators=(",", ":")) + "\n"
                ).encode("utf-8")
                _append_0600_line(self.trace_dir / "metrics-30d.jsonl", metric_bytes)
            except Exception as exc:
                self._fail_open(exc)

        self._cleanup_handles_quiet()

        if not self._disabled and self.trace_dir is not None:
            try:
                enforce_trace_quota(self.trace_dir, max_mb=self.max_mb)
            except Exception as exc:
                self._fail_open(exc)


def get_active_session() -> TraceSession | None:
    with _ACTIVE_SESSION_LOCK:
        if _ACTIVE_SESSION is not None and _ACTIVE_SESSION_PID == os.getpid():
            return _ACTIVE_SESSION
        return None


def reset_trace_for_testing() -> None:
    """Close and clear active trace state in the current process (for unit tests)."""
    global _ACTIVE_SESSION, _ACTIVE_SESSION_PID
    with _ACTIVE_SESSION_LOCK:
        cur = _ACTIVE_SESSION
        _ACTIVE_SESSION = None
        _ACTIVE_SESSION_PID = None
    if cur is not None:
        cur.close()


def install_entrypoint_trace(
    caller_file: str | os.PathLike[str],
    argv: Sequence[str] | None = None,
    project_dir: str | os.PathLike[str] | None = None,
    periodic: bool | None = None,
    *,
    http_root: str | os.PathLike[str] | None = None,
) -> TraceSession:
    """Idempotently install process-level execution trace on a script entrypoint (`ET-2`)."""
    global _ACTIVE_SESSION, _ACTIVE_SESSION_PID

    caller_str = os.fspath(caller_file)
    eff_argv = list(sys.argv if argv is None else argv)

    # Zero side effect on `--help`/`-h`/`--version`/`-V` or on `exec_trace.py`/`helper-*`.
    head_args: list[str] = []
    for tok in eff_argv[1:]:
        if tok == "--":
            break
        head_args.append(tok)
    caller_name = Path(caller_str).name
    if (
        any(tok in {"-h", "--help", "--version", "-V"} for tok in head_args)
        or caller_name == "exec_trace.py"
        or caller_name.startswith("helper-")
    ):
        return TraceSession.noop(caller_file=caller_str, argv=eff_argv)

    with _ACTIVE_SESSION_LOCK:
        if _ACTIVE_SESSION is not None and _ACTIVE_SESSION_PID == os.getpid():
            return _ACTIVE_SESSION

        stderr_ref = sys.stderr
        try:
            cli_proj = _extract_cli_project_hint(eff_argv[1:]) if project_dir is None else None
            pol = resolve_trace_policy(
                project_dir=project_dir,
                cli_project=cli_proj,
                caller_file=caller_str,
                http_root=http_root,
            )
            mode = str(pol["mode"])
            if mode == "off":
                sess = TraceSession.noop(caller_file=caller_str, argv=eff_argv)
                _ACTIVE_SESSION = sess
                _ACTIVE_SESSION_PID = os.getpid()
                return sess

            is_periodic = _is_periodic_script(caller_str) if periodic is None else bool(periodic)
            parent_id = os.environ.get(TRACE_SESSION_ENV, "").strip() or None
            sess = TraceSession.start(
                caller_file=caller_str,
                argv=eff_argv,
                trace_dir=Path(pol["trace_dir"]),  # type: ignore[arg-type]
                mode=mode,
                max_mb=int(pol["max_mb"]),  # type: ignore[arg-type]
                periodic=is_periodic,
                parent_id=parent_id,
                install_process_hooks=True,
                stderr_stream=stderr_ref,
            )
            _ACTIVE_SESSION = sess
            _ACTIVE_SESSION_PID = os.getpid()
            return sess
        except Exception as exc:
            fallback = TraceSession.noop(caller_file=caller_str, argv=eff_argv)
            fallback._stderr = stderr_ref
            fallback._fail_open(exc)
            _ACTIVE_SESSION = fallback
            _ACTIVE_SESSION_PID = os.getpid()
            return fallback


def activate_for_script_cli(
    script_file: str | os.PathLike[str],
    argv: Sequence[str] | None = None,
    *,
    project_hint: str | os.PathLike[str] | None = None,
    periodic: bool | None = None,
    http_root: str | os.PathLike[str] | None = None,
) -> TraceSession:
    """Fail-open, zero-overhead lazy CLI trace activator for operator scripts (`D-03` / `ET-2`).

    1. Immediately no-ops when `argv` (or `sys.argv[1:]`) contains `-h`, `--help`,
       `--version`, or `-V`, or when `script_file` is `exec_trace.py` / `helper-*`.
    2. Safely resolves the active project without side effects (`project_hint` ->
       `<caller_dir>/project-files` -> `<http_root>/DAY0-Prepare/activate-project` ->
       inherited `HTTP_TRACE_ACTIVE_DIR`), evaluates the 3-tier policy, and records
       session / child linkage (`HTTP_TRACE_SESSION_ID`) with full `scrub_argv` redaction.
    3. Never raises and never writes to disk when `execution-trace` is `disabled`.
    """
    try:
        caller_str = os.fspath(script_file)
        if argv is None:
            raw_sys = list(sys.argv) if getattr(sys, "argv", None) else []
            cli_tokens = [str(tok) for tok in raw_sys[1:]]
            prog_tok = str(raw_sys[0]) if raw_sys and raw_sys[0] else caller_str
        else:
            seq = [str(tok) for tok in argv]
            if seq and seq[0] == caller_str:
                prog_tok = seq[0]
                cli_tokens = seq[1:]
            else:
                prog_tok = caller_str
                cli_tokens = seq

        head_tokens: list[str] = []
        for tok in cli_tokens:
            if tok == "--":
                break
            head_tokens.append(tok)
        caller_name = Path(caller_str).name
        if (
            any(tok in {"-h", "--help", "--version", "-V"} for tok in head_tokens)
            or caller_name == "exec_trace.py"
            or caller_name.startswith("helper-")
        ):
            return TraceSession.noop(caller_file=caller_str, argv=[prog_tok, *cli_tokens])

        eff_root = _infer_http_root_from_caller(caller_str, http_root)
        cli_proj = project_hint if project_hint is not None else _extract_cli_project_hint(cli_tokens)
        resolved_proj = _resolve_project_dir_quiet(cli_proj, caller_str, eff_root)

        if "unittest" in sys.modules:
            pol = resolve_trace_policy(
                project_dir=resolved_proj,
                cli_project=cli_proj if resolved_proj is None else None,
                caller_file=caller_str,
                http_root=eff_root,
            )
            if pol.get("mode") == "off":
                return TraceSession.noop(caller_file=caller_str, argv=[prog_tok, *cli_tokens])

        return install_entrypoint_trace(
            caller_str,
            [prog_tok, *cli_tokens],
            project_dir=resolved_proj,
            periodic=periodic,
            http_root=eff_root,
        )
    except Exception:
        return TraceSession.noop()


auto_install_cli_trace = activate_for_script_cli


@contextmanager
def stage(name: str, **metadata: object):
    """Record a timed stage on the active process `TraceSession` (no-op when disabled)."""
    sess = get_active_session()
    if sess is None:
        yield
        return
    with sess.stage(name, **metadata):
        yield


def record_exit_code(rc: object) -> int:
    """Normalize and record an explicit exit code on the active `TraceSession` (no-op when disabled)."""
    normalized = _normalize_system_exit_code(rc)
    sess = get_active_session()
    if sess is not None:
        sess.record_exit_code(normalized)
    return normalized


def record_subprocess(
    argv: Sequence[object],
    *,
    returncode: int | None = None,
    elapsed_ms: int | None = None,
    timed_out: bool = False,
    error: BaseException | str | None = None,
    name: str | None = None,
) -> None:
    """Record a child subprocess call on the active `TraceSession` (no-op when disabled)."""
    sess = get_active_session()
    if sess is not None:
        sess.record_subprocess(
            argv,
            returncode=returncode,
            elapsed_ms=elapsed_ms,
            timed_out=timed_out,
            error=error,
            name=name,
        )


_OPERATOR_HOME_PATH_RE = re.compile(r"/(Users|home)/(?!anon-op\b)([A-Za-z0-9._-]+)")
_PURE_IPV4_FAST_RE = re.compile(r"^(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$")
_ANON_IPV4_POOL_CAPACITY = 4_291_584  # 130,048 (198.18.0.0/15) + 4,161,536 (100.64.0.0/10)


def _alloc_anon_ipv4(idx: int) -> str:
    """Map 1-based ``idx`` onto collision-free RFC 2544 (`198.18.0.0/15`) + RFC 6598 (`100.64.0.0/10`) unicast IPv4s."""
    if idx < 1 or idx > _ANON_IPV4_POOL_CAPACITY:
        raise RuntimeError(
            f"IPv4 anonymizer pool exhausted at index {idx} (max {_ANON_IPV4_POOL_CAPACITY} unique IPs)"
        )
    off = idx - 1
    if off < 130_048:
        b1 = 18 + (off // 65_024)
        rem = off % 65_024
        b2 = rem // 254
        b3 = (rem % 254) + 1
        return f"198.{b1}.{b2}.{b3}"
    rem2 = off - 130_048
    b1 = 64 + (rem2 // 65_024)
    rem3 = rem2 % 65_024
    b2 = rem3 // 254
    b3 = (rem3 % 254) + 1
    return f"100.{b1}.{b2}.{b3}"


class _TraceAnonymizer:
    """Deterministic one-way session anonymizer for `exec_trace.py export --anonymize` (`R26-07b`)."""

    def __init__(self, project_dir: Path | None) -> None:
        self._host_map: dict[str, str] = {}
        self._ip_map: dict[str, str] = {}
        self._mac_map: dict[str, str] = {}
        self.project_name = project_dir.name if project_dir is not None else None
        self._path_replacements: list[tuple[str, str]] = []

        seen_prefixes: set[str] = set()
        if project_dir is not None:
            for p_cand in (str(project_dir), str(project_dir.resolve(strict=False))):
                p_clean = p_cand.rstrip("/")
                if len(p_clean) > 4 and p_clean not in seen_prefixes:
                    seen_prefixes.add(p_clean)
                    self._path_replacements.append((p_clean, "<PROJECT_DIR>"))

        raw_env_home = (os.environ.get("HOME") or "").strip()
        home_cands = [raw_env_home]
        try:
            home_cands.append(str(Path.home()))
        except Exception:
            pass
        for h_raw in home_cands:
            if not h_raw:
                continue
            for h_cand in (h_raw, str(Path(h_raw).resolve(strict=False))):
                h_clean = h_cand.rstrip("/")
                if len(h_clean) > 4 and h_clean not in seen_prefixes:
                    seen_prefixes.add(h_clean)
                    self._path_replacements.append((h_clean, "<HOME>"))

        self._path_replacements.sort(key=lambda kv: -len(kv[0]))
        self._sorted_hosts: list[tuple[re.Pattern[str], str]] = []

        if project_dir is not None:
            csv_file = project_dir / "02-devices_config.csv"
            if csv_file.is_file():
                try:
                    import csv
                    with csv_file.open("r", encoding="utf-8-sig", newline="") as fh:
                        reader = csv.DictReader(fh)
                        for row in reader:
                            hn = str((row or {}).get("hostname") or "").strip()
                            if hn and hn not in self._host_map:
                                self._host_map[hn] = f"host-{len(self._host_map) + 1:03d}"
                except Exception:
                    pass
            self._sorted_hosts = [
                (re.compile(re.escape(real_hn), flags=re.IGNORECASE), anon_hn)
                for real_hn, anon_hn in sorted(self._host_map.items(), key=lambda kv: -len(kv[0]))
            ]

    def _map_single_ip_str(self, ip: str) -> str:
        if ip in ("127.0.0.1", "0.0.0.0", "255.255.255.255"):
            return ip
        parts = ip.split(".")
        if len(parts) != 4 or any(not p.isdigit() or int(p) > 255 for p in parts):
            return ip
        if parts[0] == "127":
            return ip
        mapped = self._ip_map.get(ip)
        if mapped is None:
            mapped = _alloc_anon_ipv4(len(self._ip_map) + 1)
            self._ip_map[ip] = mapped
        return mapped

    def _anon_ip(self, match: re.Match[str]) -> str:
        return self._map_single_ip_str(match.group(0))

    def _anon_mac(self, match: re.Match[str]) -> str:
        mac = match.group(0).lower().replace("-", ":")
        mapped = self._mac_map.get(mac)
        if mapped is None:
            idx = len(self._mac_map) + 1
            hi = (idx >> 8) & 0xFF
            lo = idx & 0xFF
            if idx <= 0xFFFF:
                mapped = f"02:00:aa:bb:{hi:02x}:{lo:02x}"
            else:
                b3 = (idx >> 16) & 0xFF
                mapped = f"02:00:ac:{b3:02x}:{hi:02x}:{lo:02x}"
            self._mac_map[mac] = mapped
        return mapped

    def transform(self, text: str) -> str:
        if len(text) <= 15 and _PURE_IPV4_FAST_RE.fullmatch(text):
            return self._map_single_ip_str(text)
        out = scrub_trace_text(text)
        for src_p, dst_tok in self._path_replacements:
            if src_p in out:
                out = out.replace(src_p, dst_tok)
        out = _OPERATOR_HOME_PATH_RE.sub(r"/\1/anon-op", out)
        if self.project_name:
            out = out.replace(self.project_name, "anon-project")
        for pat_hn, anon_hn in self._sorted_hosts:
            out = pat_hn.sub(anon_hn, out)
        out = _MAC_ANON_RE.sub(self._anon_mac, out)
        out = _IPV4_ANON_RE.sub(self._anon_ip, out)
        return out


def _collect_status_payload(pol: Mapping[str, object]) -> dict[str, object]:
    tdir = Path(pol["trace_dir"])  # type: ignore[arg-type]
    proj = pol.get("project_dir")
    exists = tdir.is_dir()
    sessions_cnt = len(_pool_entries_sorted_oldest_first(tdir / "sessions")) if exists else 0
    periodic_cnt = len(_pool_entries_sorted_oldest_first(tdir / "periodic")) if exists else 0
    crashes_cnt = len(_pool_entries_sorted_oldest_first(tdir / "crashes")) if exists else 0
    metrics_lines = 0
    if exists and (tdir / "metrics-30d.jsonl").is_file():
        try:
            metrics_lines = sum(
                1 for ln in (tdir / "metrics-30d.jsonl").read_text(encoding="utf-8", errors="replace").splitlines()
                if ln.strip()
            )
        except OSError:
            metrics_lines = 0
    total_bytes = (
        _tree_size_bytes(tdir / "metrics-30d.jsonl")
        + _tree_size_bytes(tdir / "sessions")
        + _tree_size_bytes(tdir / "periodic")
        + _tree_size_bytes(tdir / "crashes")
    ) if exists else 0
    return {
        "effective_mode": pol["mode"],
        "active_source": pol["source"],
        "trace_dir": str(tdir),
        "trace_dir_exists": exists,
        "max_mb": pol["max_mb"],
        "project_dir": str(proj) if proj is not None else None,
        "sessions_count": sessions_cnt,
        "periodic_count": periodic_cnt,
        "crashes_count": crashes_cnt,
        "metrics_lines": metrics_lines,
        "total_bytes": total_bytes,
    }


def _collect_report_payload(pol: Mapping[str, object]) -> dict[str, object]:
    status = _collect_status_payload(pol)
    tdir = Path(pol["trace_dir"])  # type: ignore[arg-type]

    by_script: dict[str, list[dict[str, object]]] = {}
    metrics_file = tdir / "metrics-30d.jsonl"
    if metrics_file.is_file():
        for raw_ln in metrics_file.read_text(encoding="utf-8", errors="replace").splitlines():
            if not raw_ln.strip():
                continue
            try:
                rec = json.loads(raw_ln)
            except ValueError:
                continue
            if isinstance(rec, dict):
                scr = str(rec.get("script") or "unknown")
                by_script.setdefault(scr, []).append(rec)

    script_stats: dict[str, dict[str, object]] = {}
    for scr, rows in sorted(by_script.items()):
        durations = [int(r.get("elapsed_ms") or 0) for r in rows]
        rss_vals = [int(r.get("rss_kb") or 0) for r in rows]
        failures = sum(1 for r in rows if int(r.get("rc") or 0) != 0)
        script_stats[scr] = {
            "count": len(rows),
            "p50_ms": int(statistics.median(durations)) if durations else 0,
            "max_ms": max(durations) if durations else 0,
            "max_rss_kb": max(rss_vals) if rss_vals else 0,
            "nonzero_rc_count": failures,
        }

    crashes: list[dict[str, object]] = []
    for cdir in reversed(_pool_entries_sorted_oldest_first(tdir / "crashes")):
        cfile = cdir / "crash.json"
        if not cfile.is_file():
            continue
        try:
            cdoc = json.loads(cfile.read_text(encoding="utf-8"))
            crashes.append({
                "crash_id": cdoc.get("crash_id", cdir.name),
                "ts": cdoc.get("ts"),
                "entry_script": cdoc.get("entry_script"),
                "kind": cdoc.get("kind"),
                "rc": cdoc.get("rc"),
                "detail_head": str(cdoc.get("detail") or "").splitlines()[:3],
            })
        except Exception:
            continue

    return {
        **status,
        "scripts": script_stats,
        "crashes": crashes,
    }


def export_trace_bundle(
    *,
    pol: Mapping[str, object],
    output_file: str | os.PathLike[str] | None = None,
    anonymize: bool = False,
) -> Path:
    """Create a `0600` `.tar.gz` trace bundle with `contains_project_credentials: false`."""
    tdir = Path(pol["trace_dir"])  # type: ignore[arg-type]
    proj_dir = pol.get("project_dir")
    proj_path = Path(proj_dir) if isinstance(proj_dir, (str, Path)) else None
    raw_proj_label = proj_path.name if proj_path is not None else "standalone"
    bundle_proj_label = "anon-project" if anonymize else re.sub(r"[^A-Za-z0-9_.-]+", "-", raw_proj_label)

    if output_file is not None:
        out_path = Path(output_file).expanduser().resolve(strict=False)
    else:
        # Export outside the scanned pools, even if the trace source is customized.
        directory = proj_path / "99-output-trace" if proj_path is not None else tdir
        _ensure_private_dir(directory)
        out_path = directory / f"trace-bundle-{bundle_proj_label}-{_utc_compact_ts()}.tar.gz"

    out_path.parent.mkdir(parents=True, exist_ok=True)
    anonymizer = _TraceAnonymizer(proj_path) if anonymize else None

    staged_members: list[tuple[str, bytes]] = []

    def _collect_from_trace_dir() -> None:
        if not tdir.is_dir():
            return
        candidates: list[tuple[str, Path]] = []
        for top_file in (".trace-mode", "metrics-30d.jsonl"):
            fp = tdir / top_file
            if fp.is_file() and not fp.is_symlink():
                candidates.append((top_file.lstrip("."), fp))
        for pool in ("sessions", "periodic", "crashes"):
            pdir = tdir / pool
            if not pdir.is_dir() or pdir.is_symlink():
                continue
            for root_str, dirs, files in os.walk(pdir, followlinks=False):
                dirs.sort()
                files.sort()
                cur_root = Path(root_str)
                dirs[:] = [d for d in dirs if not (cur_root / d).is_symlink()]
                for fn in files:
                    if fn.startswith(".active.lock") or fn.endswith(".tmp") or _is_credential_filename(fn):
                        continue
                    fpath = cur_root / fn
                    if fpath.is_symlink() or not fpath.is_file():
                        continue
                    rel_arc = fpath.relative_to(tdir).as_posix()
                    candidates.append((rel_arc, fpath))

        for arcname, fpath in candidates:
            if any(_is_credential_filename(part) for part in Path(arcname).parts):
                continue
            try:
                raw_text = fpath.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            scrubbed_first = scrub_trace_text(raw_text)
            cleaned_text = (
                anonymizer.transform(scrubbed_first)
                if anonymizer is not None
                else scrubbed_first
            )
            if anonymizer is not None:
                arcname = anonymizer.transform(arcname)
            staged_members.append((arcname, cleaned_text.encode("utf-8")))

    if tdir.is_dir():
        try:
            with _trace_mutex(tdir):
                _collect_from_trace_dir()
        except OSError:
            _collect_from_trace_dir()

    manifest = {
        "schema_version": 1,
        "bundle_type": "execution-trace",
        "created_at": _utc_now_iso(),
        "project": bundle_proj_label,
        "anonymized": bool(anonymize),
        "contains_project_credentials": False,
        "member_count": len(staged_members),
        "members": [
            {
                "path": name,
                "size_bytes": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
            }
            for name, data in staged_members
        ],
    }
    manifest_bytes = (json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")

    fd, tmp_tar = tempfile.mkstemp(prefix=".trace-bundle.", suffix=".tar.gz", dir=str(out_path.parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as raw_fh:
            fd = -1
            with tarfile.open(fileobj=raw_fh, mode="w:gz") as tf:
                now_epoch = int(time.time())
                for arcname, payload in [("trace-manifest.json", manifest_bytes), *staged_members]:
                    info = tarfile.TarInfo(name=arcname)
                    info.size = len(payload)
                    info.mode = 0o600
                    info.mtime = now_epoch
                    info.uid = 0
                    info.gid = 0
                    info.uname = "root"
                    info.gname = "root"
                    tf.addfile(info, io.BytesIO(payload))
        os.replace(tmp_tar, out_path)
        os.chmod(out_path, 0o600)
    except Exception:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(tmp_tar)
        except OSError:
            pass
        raise

    return out_path


def build_parser() -> argparse.ArgumentParser:
    parser = cli_args.create_parser(
        description="HTTP-ZTP 生产部署脚本执行黑匣子管理工具（off/light/verbose 三档热开关、状态报表与零凭据脱敏导出）。",
        epilog=HELP_EPILOG,
    )
    subparsers = parser.add_subparsers(dest="subcommand", required=True)

    p_on = subparsers.add_parser(
        "on",
        help="动态开启执行追踪热开关（写入 0600 .trace-mode，无需修改 01-global.yaml 或重跑 load）。",
    )
    p_on.add_argument(
        "--mode",
        choices=("light", "verbose"),
        default="light",
        help="追踪详细度档位：light（默认，记录指标、阶段耗时与异常现场）；verbose（附加 DEBUG 与脱敏终端镜像）。",
    )
    cli_args.add_project_arg(p_on)
    cli_args.add_json_arg(p_on)

    p_off = subparsers.add_parser(
        "off",
        help="动态关闭执行追踪热开关（无需修改 01-global.yaml）。",
    )
    cli_args.add_project_arg(p_off)
    cli_args.add_json_arg(p_off)

    p_status = subparsers.add_parser(
        "status",
        help="只读查看当前生效追踪档位、优先级来源与四池文件统计。",
    )
    cli_args.add_project_arg(p_status)
    cli_args.add_json_arg(p_status)

    p_report = subparsers.add_parser(
        "report",
        help="只读汇总各脚本运行次数、P50/Max 耗时、峰值内存与 crashes/ 异常栈摘要。",
    )
    cli_args.add_project_arg(p_report)
    cli_args.add_json_arg(p_report)

    p_export = subparsers.add_parser(
        "export",
        help="打包导出 0600 脱敏追踪归档包（内含 trace-manifest.json，绝不包含 cre.json 或私钥）。",
        description="默认导出到所选项目的 99-output-trace/。独立追踪使用追踪目录，-o 可指定文件。",
    )
    cli_args.add_output_file_arg(p_export)
    p_export.add_argument(
        "--anonymize",
        action="store_true",
        help="在基础凭据脱敏之上，进一步将项目名、设备主机名、IPv4 与 MAC 替换为匿名占位符。",
    )
    cli_args.add_project_arg(p_export)
    cli_args.add_json_arg(p_export)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        resolved_proj: Path | None = None
        if args.project is not None:
            pl = importlib.import_module("project_loader")
            resolved_proj = pl.resolve_project_dir(cli_project=args.project, http_root=REPO_ROOT)

        elif os.path.lexists(SCRIPT_DIR / "project-files"):
            # Do not silently fall back to a standalone trace when the setup link is broken.
            pl = importlib.import_module("project_loader")
            resolved_proj = pl.resolve_project_dir(caller_file=__file__, http_root=REPO_ROOT)
        pol = resolve_trace_policy(project_dir=resolved_proj, http_root=REPO_ROOT)
        tdir = Path(pol["trace_dir"])  # type: ignore[arg-type]

        if args.subcommand == "on":
            _ensure_trace_pools(tdir)
            _atomic_write_0600(tdir / ".trace-mode", f"{args.mode}\n".encode("utf-8"))
            updated = resolve_trace_policy(project_dir=resolved_proj, http_root=REPO_ROOT)
            if args.json:
                sys.stdout.write(json.dumps(_collect_status_payload(updated), ensure_ascii=False, indent=2) + "\n")
            else:
                sys.stdout.write(f"[OK] 执行追踪已开启：mode={args.mode} (trace_dir={tdir})\n")
            return 0

        if args.subcommand == "off":
            if pol.get("tier3_status") == "enabled":
                _ensure_private_dir(tdir)
                _atomic_write_0600(tdir / ".trace-mode", b"off\n")
            else:
                mode_file = tdir / ".trace-mode"
                if os.path.lexists(mode_file):
                    os.unlink(mode_file)
            updated = resolve_trace_policy(project_dir=resolved_proj, http_root=REPO_ROOT)
            if args.json:
                sys.stdout.write(json.dumps(_collect_status_payload(updated), ensure_ascii=False, indent=2) + "\n")
            else:
                sys.stdout.write(f"[OK] 执行追踪已关闭 (effective_mode={updated['mode']}, trace_dir={tdir})\n")
            return 0

        if args.subcommand == "status":
            st_payload = _collect_status_payload(pol)
            if args.json:
                sys.stdout.write(json.dumps(st_payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n")
            else:
                sys.stdout.write(
                    f"Execution Trace Status: mode={st_payload['effective_mode']} "
                    f"(source={st_payload['active_source']}, max_mb={st_payload['max_mb']})\n"
                    f"  trace_dir : {st_payload['trace_dir']} (exists={st_payload['trace_dir_exists']})\n"
                    f"  pools     : sessions={st_payload['sessions_count']}, "
                    f"periodic={st_payload['periodic_count']}, crashes={st_payload['crashes_count']}, "
                    f"metrics_lines={st_payload['metrics_lines']}, total_bytes={st_payload['total_bytes']}\n"
                )
            return 0

        if args.subcommand == "report":
            rep_payload = _collect_report_payload(pol)
            if args.json:
                sys.stdout.write(json.dumps(rep_payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n")
            else:
                sys.stdout.write(
                    f"=== Execution Trace Report (mode={rep_payload['effective_mode']}, "
                    f"crashes={rep_payload['crashes_count']}) ===\n"
                )
                scripts = rep_payload.get("scripts")
                if isinstance(scripts, dict) and scripts:
                    for sname, svals in scripts.items():
                        sys.stdout.write(
                            f"  - {sname}: runs={svals['count']}, p50={svals['p50_ms']}ms, "
                            f"max={svals['max_ms']}ms, max_rss={svals['max_rss_kb']}KB, "
                            f"rc!=0={svals['nonzero_rc_count']}\n"
                        )
                else:
                    sys.stdout.write("  (暂无脚本运行记录)\n")
            return 0

        if args.subcommand == "export":
            out_bundle = export_trace_bundle(
                pol=pol,
                output_file=args.output,
                anonymize=bool(args.anonymize),
            )
            if args.json:
                sys.stdout.write(
                    json.dumps(
                        {
                            "output": str(out_bundle),
                            "anonymized": bool(args.anonymize),
                            "contains_project_credentials": False,
                        },
                        ensure_ascii=False,
                        indent=2,
                    )
                    + "\n"
                )
            else:
                sys.stdout.write(f"[OK] 脱敏追踪包已导出（0600，不含项目凭据）：{out_bundle}\n")
            return 0
    except Exception as exc:
        sys.stderr.write(f"ERROR: {exc}\n")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
