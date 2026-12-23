#!/usr/bin/env python3
"""Read-only gate: would this CableTracker or Switch sync run change the online Issue Tracker's format?

The online Issue Tracker is a shared standard format (owner 2026-10-23, v3.1.22 P10):
- Permitted target worksheets are strictly limited to the 5 business/import sheets:
    1) `ETH&IB Switch` (21 columns; Col 5 `RU` and Col 9 `Model` `VLOOKUP` formulas plus
       Col 13 `NVEX Case ID` and Cols 15..21 operator fields are strictly protected)
    2) `ETH Cabling` (31 columns)
    3) `IB Cabling` (31 columns)
    4) `LLDPQ_Import` / `LLDPQ_Import_GS`
    5) `CVT_Import_GMI` / `CVT_Import_GS` / `CVT_Import`
  Any write to any of the other 12 template worksheets (or any unknown sheet) is refused.
- Permitted writes:
    * `A1` timestamp updates on sheets whose `A1` already carries a `"... at:"` timestamp banner;
    * Data rows strictly below the header row on the configured target sheets (excluding protected
      formula/operator columns on `ETH&IB Switch`);
    * Exact narrow one-time exemption when `cabletracker-v3.0` appends `["Cabling Result", "Cabling Reason"]`
      as the trailing 2 columns on a legacy 63/64-column `*_Import` worksheet (forbidding any column rename,
      deletion, reorder, or mid-table insertion).

    python3 format_precheck.py --credentials cre.json --engine-command-json command.json [--snapshot S]
    python3 format_precheck.py --credentials cre.json --spreadsheet-id ID --compare-snapshot S [--google-proxy URL]

Exit 0: no format change. Exit 3: the run would change (or did change) the format; the report lists
every finding. Exit 2: the check itself could not run. Never prints cell values below the header rows
or proxy/service-account credentials.
"""

from __future__ import annotations

import argparse
import copy
import importlib.util
import json
from pathlib import Path
import re
import sys
import tempfile
from typing import Callable, Iterable, Sequence
from urllib.parse import unquote, urlsplit, urlunsplit

BASE = Path(__file__).resolve().parent
HTTP_ROOT = BASE.parent.parent
if str(HTTP_ROOT) not in sys.path:
    sys.path.insert(0, str(HTTP_ROOT))

RUNNER = BASE / "cabletracker/cabletracker_runner.py"
READ_ONLY_SCOPE = "https://www.googleapis.com/auth/spreadsheets.readonly"
TIMESTAMP_TITLE = re.compile(r"^\s*[A-Za-z][A-Za-z ]* at\s*:", re.IGNORECASE)
TITLE_BANNER = re.compile(r"^\s*NVIDIA\s*-\s*.*Issue Tracker", re.IGNORECASE)
READ_METHODS = frozenset({"get", "batchGet", "getByDataFilter", "batchGetByDataFilter"})
A1 = re.compile(r"^(?:'((?:[^']|'')+)'|([^!]+))(?:!(.*))?$")
CELL = re.compile(r"^([A-Za-z]*)(\d*)$")
PROXY_CRED_RE = re.compile(r"((?:http|https|socks5|socks5h)://)([^/@\s]+@)", re.IGNORECASE)

IMPORT_SHEET_NAMES = frozenset({
    "cvt_import",
    "cvt_import_gs",
    "cvt_import_gmi",
    "lldpq_import",
    "lldpq_import_gs",
})
PERMITTED_TARGET_SHEETS = IMPORT_SHEET_NAMES | frozenset({
    "eth&ib switch",
    "eth cabling",
    "ib cabling",
})
IMPORT_SHEET_SIBLINGS: dict[str, tuple[str, ...]] = {
    "cvt_import_gs": ("CVT_Import_GS", "CVT_Import_GMI"),
    "cvt_import_gmi": ("CVT_Import_GMI", "CVT_Import_GS"),
    "lldpq_import_gs": ("LLDPQ_Import_GS", "LLDPQ_Import"),
    "lldpq_import": ("LLDPQ_Import", "LLDPQ_Import_GS"),
}
CABLING_AUDIT_HEADERS = ["Cabling Result", "Cabling Reason"]
LEGACY_IMPORT_WIDTHS = frozenset({63, 64})
# 1-based protected columns on `ETH&IB Switch` (21 columns total):
# Col 5 = RU (VLOOKUP), Col 9 = Model (VLOOKUP), Col 13 = NVEX Case ID, Cols 15..21 = Owner..Remark(NV).
SWITCH_SHEET_TOTAL_COLS = 21
SWITCH_PROTECTED_COLS = frozenset({5, 9, 13, 15, 16, 17, 18, 19, 20, 21})

FORBIDDEN_ENGINE_BOOL_FLAGS = frozenset({
    "--refresh-cvt-sum",
    "--refresh-cabling-sum",
    "--enable-cabling-events",
    "--refresh-agent-status",
    "--enable-bcm",
    "--ai-recommendations",
    "--ai-after-remediation",
    "--refresh-ai-only",
    "--refresh-ai-recommendations",
    "--list-ai-models",
})
FORBIDDEN_INSTANCE_BOOL_KEYS = frozenset({
    "refresh_cvt_sum",
    "refresh_cabling_sum",
    "cabling_events_enabled",
    "enable_cabling_events",
    "refresh_agent_status",
    "bcm_enabled",
    "enable_bcm",
    "ai_recommendations",
    "ai_after_remediation",
})


class ShadowFinished(BaseException):
    """Raised at the first data write: the engine's preparation left the format unchanged."""


class FormatChange(BaseException):
    """Raised at the first write that would change the format; never caught by the engine."""


def redact_secrets(text: str) -> str:
    """Mask any embedded proxy user:pass@ credentials before logging or error reporting."""
    return PROXY_CRED_RE.sub(r"\1***@", str(text or ""))


def column_number(letters: str) -> int:
    number = 0
    for char in letters.upper():
        number = number * 26 + ord(char) - 64
    return number


def parse_range(text: str) -> tuple:
    """`'Sheet'!A3:BK` -> `("Sheet", first_row, last_row, first_col, last_col)`; `None` means open."""
    match = A1.match(str(text).strip())
    if not match:
        raise ValueError(f"unreadable range {text!r}")
    sheet = (match.group(1) or "").replace("''", "'") if match.group(1) else (match.group(2) or "").strip()
    cells = (match.group(3) or "").strip()
    if not cells:
        return sheet, None, None, None, None
    start, _, end = cells.partition(":")
    first, last = CELL.match(start), CELL.match(end or start)
    if not first or not last:
        raise ValueError(f"unreadable range {text!r}")

    def row(value):
        return int(value) if value else None

    def col(value):
        return column_number(value) if value else None

    return sheet, row(first.group(2)), row(last.group(2)), col(first.group(1)), col(last.group(1))


def _trim_trailing_empty(values: Sequence[object]) -> list[str]:
    cleaned = [str(cell) for cell in values]
    while cleaned and not cleaned[-1].strip():
        cleaned.pop()
    return cleaned


def is_valid_legacy_audit_header_append(before_headers: Sequence[object], after_headers: Sequence[object]) -> bool:
    """True ONLY when `after_headers` equals a 63/64-col legacy import header + `['Cabling Result', 'Cabling Reason']`."""
    before = _trim_trailing_empty(before_headers)
    after = _trim_trailing_empty(after_headers)
    return (
        len(before) in LEGACY_IMPORT_WIDTHS
        and not any(h in before for h in CABLING_AUDIT_HEADERS)
        and after == before + CABLING_AUDIT_HEADERS
    )


def assert_allowed_engine_argv(engine_argv: Sequence[str]) -> None:
    """Enforce P10 strict scope boundary (`FB2-10`): reject out-of-scope CableTracker features."""
    tokens = list(engine_argv)
    idx = 0
    instances_cfg_path: Path | None = None
    while idx < len(tokens):
        tok = str(tokens[idx])
        opt, eq, val = tok.partition("=")
        if opt in FORBIDDEN_ENGINE_BOOL_FLAGS:
            next_val = val if eq else (tokens[idx + 1] if idx + 1 < len(tokens) and not str(tokens[idx + 1]).startswith("-") else "true")
            if str(next_val).strip().casefold() not in {"false", "0", "no", "off"}:
                raise FormatChange(f"forbidden out-of-scope CableTracker option {opt} (FB2-10)")
        if opt == "--source-transport":
            transport = val if eq else (tokens[idx + 1] if idx + 1 < len(tokens) else "")
            if str(transport).strip().casefold() == "api":
                raise FormatChange("forbidden CableTracker API collector transport (FB2-10)")
        if opt == "--source-api-url":
            raise FormatChange("forbidden CableTracker --source-api-url option (FB2-10)")
        if opt in {"--instances-config", "--instance-config"}:
            cfg_str = val if eq else (tokens[idx + 1] if idx + 1 < len(tokens) else "")
            if cfg_str:
                instances_cfg_path = Path(cfg_str)
        idx += 1

    if instances_cfg_path is not None and instances_cfg_path.is_file():
        doc = json.loads(instances_cfg_path.read_text(encoding="utf-8"))
        if isinstance(doc, dict):
            blocks = [doc.get("common"), doc.get("defaults"), *(doc.get("instances") or [])]
            for blk in blocks:
                if not isinstance(blk, dict):
                    continue
                candidates = [blk, *(v for v in blk.values() if isinstance(v, dict))]
                for sub in candidates:
                    for bad_key in FORBIDDEN_INSTANCE_BOOL_KEYS:
                        if bool(sub.get(bad_key)):
                            raise FormatChange(f"forbidden CableTracker instances option {bad_key}=true (FB2-10)")
                    if str(sub.get("source_transport") or "").strip().casefold() == "api":
                        raise FormatChange("forbidden CableTracker instances source_transport=api (FB2-10)")


class Document:
    """What the gate knows about the target document: worksheet titles/ids, title rows, and header cells."""

    def __init__(
        self,
        sheets: dict,
        first_cells: Callable[[str], str],
        header_cells: Callable[[str], list[str]] | None = None,
    ):
        self.by_title = {title.casefold(): title for title in sheets}
        self.by_id = {sheet_id: title for title, sheet_id in sheets.items()}
        self._first_cells = first_cells
        self._header_cells = header_cells
        self._first_cache: dict[str, str] = {}
        self._header_rows: dict[str, int] = {}
        self._header_values: dict[str, list[str]] = {}

    def first_cell(self, title: str) -> str:
        if title not in self._first_cache:
            self._first_cache[title] = str(self._first_cells(title) or "")
        return self._first_cache[title]

    def has_timestamp_banner(self, title: str) -> bool:
        return bool(TIMESTAMP_TITLE.match(self.first_cell(title)))

    def header_row(self, title: str) -> int:
        """2 when row 1 is a `'... at:'` timestamp row or `'NVIDIA - ... Issue Tracker'` banner, else 1."""
        if title not in self._header_rows:
            first = self.first_cell(title)
            self._header_rows[title] = 2 if (TIMESTAMP_TITLE.match(first) or TITLE_BANNER.match(first)) else 1
        return self._header_rows[title]

    def header_values(self, title: str) -> list[str]:
        if title not in self._header_values:
            raw = self._header_cells(title) if self._header_cells is not None else []
            self._header_values[title] = _trim_trailing_empty(raw)
        return list(self._header_values[title])

    def set_cached_headers(self, title: str, headers: Sequence[str]) -> None:
        self._header_values[title] = _trim_trailing_empty(headers)


def resolve_import_sheet_for_document(by_title: dict[str, str], requested: str) -> str:
    """Resolve `LLDPQ_Import` <-> `LLDPQ_Import_GS` and `CVT_Import_GMI` <-> `CVT_Import_GS` against live titles."""
    folded = str(requested or "").strip().casefold()
    if folded in by_title:
        return by_title[folded]
    for candidate in IMPORT_SHEET_SIBLINGS.get(folded, ()):
        hit = by_title.get(candidate.casefold())
        if hit is not None:
            return hit
    return requested


class Policy:
    def __init__(self, document: Document, data_sheets: Iterable[str]):
        self.document = document
        normalized_sheets: set[str] = set()
        for name in data_sheets:
            folded = str(name).strip().casefold()
            if folded not in PERMITTED_TARGET_SHEETS:
                raise FormatChange(
                    f"target worksheet {name!r} is outside the 5 permitted Issue Tracker sheets"
                )
            normalized_sheets.add(folded)
        self.data_sheets = normalized_sheets
        self.allowed: list[str] = []
        self.exemptions: list[str] = []

    def _sheet(self, name: str) -> str | None:
        return self.document.by_title.get(str(name).casefold())

    def judge_range(self, text: str, values=None) -> str:
        sheet, first_row, last_row, first_col, last_col = parse_range(text)
        title = self._sheet(sheet)
        if title is None:
            raise FormatChange(f"write to a worksheet that does not exist: {sheet!r}")
        folded = title.casefold()
        if folded not in self.data_sheets:
            raise FormatChange(f"write to {title!r}, which is not an import or Cabling worksheet of this run")
        header = self.document.header_row(title)

        if folded == "eth&ib switch":
            if first_row is None or first_row <= header:
                raise FormatChange(f"write to the title/header rows of {title!r} ({text})")
            if first_col is None or last_col is None or last_col > SWITCH_SHEET_TOTAL_COLS:
                raise FormatChange(f"unbounded or out-of-range column write on {title!r} ({text})")
            touched_cols = set(range(first_col, last_col + 1))
            forbidden_cols = sorted(touched_cols & SWITCH_PROTECTED_COLS)
            if forbidden_cols:
                raise FormatChange(
                    f"write to protected formula/operator column(s) {forbidden_cols} of {title!r} ({text})"
                )
            return "data"

        if first_row is not None and last_row is not None and last_row < first_row:
            raise FormatChange(f"inverted row range on {title!r} ({text})")
        if first_col is not None and last_col is not None and last_col < first_col:
            raise FormatChange(f"inverted column range on {title!r} ({text})")

        if folded in {"eth cabling", "ib cabling"}:
            if first_row is not None and first_row > header:
                return "data"

        if first_row is not None and first_row > header:
            return "data"

        if (
            header == 2
            and self.document.has_timestamp_banner(title)
            and first_row == 1
            and last_row == 1
            and first_col in (None, 1)
            and last_col in (None, 1)
            and isinstance(values, list)
            and len(values) == 1
            and len(values[0]) == 1
            and TIMESTAMP_TITLE.match(str(values[0][0]))
        ):
            self.allowed.append(f"{title!r} A1 timestamp")
            return "allowed"

        # Narrow v3.0 header exemption: trailing `["Cabling Result", "Cabling Reason"]` on 63/64-col `*_Import`.
        if (
            folded in IMPORT_SHEET_NAMES
            and first_row == header
            and last_row in (None, header)
            and isinstance(values, list)
            and len(values) == 1
            and isinstance(values[0], list)
        ):
            cur_hdr = self.document.header_values(title)
            written_row = [str(cell) for cell in values[0]]
            if first_col in (None, 1) and is_valid_legacy_audit_header_append(cur_hdr, written_row):
                self.document.set_cached_headers(title, cur_hdr + CABLING_AUDIT_HEADERS)
                self.exemptions.append(f"{title!r} trailing {CABLING_AUDIT_HEADERS} header append")
                return "allowed"
            if (
                first_col == len(cur_hdr) + 1
                and last_col in (None, len(cur_hdr) + 2)
                and len(cur_hdr) in LEGACY_IMPORT_WIDTHS
                and not any(h in cur_hdr for h in CABLING_AUDIT_HEADERS)
                and written_row == CABLING_AUDIT_HEADERS
            ):
                self.document.set_cached_headers(title, cur_hdr + CABLING_AUDIT_HEADERS)
                self.exemptions.append(f"{title!r} trailing {CABLING_AUDIT_HEADERS} header append")
                return "allowed"

        raise FormatChange(f"write to the title/header rows of {title!r} ({text})")

    def values_write(self, method: str, kwargs: dict) -> None:
        body = kwargs.get("body") or {}
        if method in ("update", "append", "clear"):
            items = [(kwargs.get("range"), body.get("values"))]
        elif method == "batchUpdate":
            items = [(item.get("range"), item.get("values")) for item in body.get("data", [])]
        elif method == "batchClear":
            items = [(text, None) for text in body.get("ranges", [])]
        else:
            raise FormatChange(f"unknown values write {method!r}")
        verdicts = [self.judge_range(text, values) for text, values in items]
        if "data" in verdicts:
            raise ShadowFinished()

    def batch_update(self, kwargs: dict) -> None:
        requests = (kwargs.get("body") or {}).get("requests", [])
        data = False
        for request in requests:
            for kind, spec in request.items():
                grid = (spec or {}).get("range") or (spec or {}).get("destination") or {}
                if kind in ("insertDimension", "deleteDimension", "appendDimension") and (
                    (spec or {}).get("range", spec or {}).get("dimension") == "ROWS"
                ):
                    rows = (spec or {}).get("range", {})
                    title = self.document.by_id.get(rows.get("sheetId", (spec or {}).get("sheetId")))
                    if title and title.casefold() in self.data_sheets:
                        if title.casefold() == "eth&ib switch" and kind != "appendDimension":
                            raise FormatChange(f"{kind} on {title!r} would shift row-bound VLOOKUP formulas")
                        if int(rows.get("startIndex", self.document.header_row(title))) >= self.document.header_row(title):
                            data = True
                            continue
                if kind == "appendDimension" and (spec or {}).get("dimension") == "COLUMNS":
                    title = self.document.by_id.get((spec or {}).get("sheetId"))
                    length = int((spec or {}).get("length", 0))
                    if title and title.casefold() in self.data_sheets and title.casefold() in IMPORT_SHEET_NAMES:
                        cur_hdr = self.document.header_values(title)
                        if (
                            len(cur_hdr) in LEGACY_IMPORT_WIDTHS
                            and not any(h in cur_hdr for h in CABLING_AUDIT_HEADERS)
                            and length in {1, 2}
                        ):
                            self.exemptions.append(f"{title!r} appendDimension COLUMNS +{length}")
                            continue
                if kind in ("repeatCell", "updateCells", "setDataValidation") and "sheetId" in grid:
                    title = self.document.by_id.get(grid["sheetId"])
                    if (
                        title
                        and title.casefold() in self.data_sheets
                        and title.casefold() != "eth&ib switch"
                        and int(grid.get("startRowIndex", 0)) >= self.document.header_row(title)
                    ):
                        data = True
                        continue
                raise FormatChange(f"{kind} request would change the document structure or header formatting")
        if data:
            raise ShadowFinished()


class _Request:
    def __init__(self, run: Callable):
        self._run = run

    def execute(self, *args, **kwargs):
        return self._run(*args, **kwargs)


class _Values:
    def __init__(self, real, policy: Policy):
        self._real, self._policy = real, policy

    def __getattr__(self, method):
        def call(**kwargs):
            if method in READ_METHODS:
                return getattr(self._real, method)(**kwargs)
            return _Request(lambda *a, **k: self._policy.values_write(method, kwargs))

        return call


class _Spreadsheets:
    def __init__(self, real, policy: Policy):
        self._real, self._policy = real, policy

    def values(self):
        return _Values(self._real.values(), self._policy)

    def __getattr__(self, method):
        def call(**kwargs):
            if method in READ_METHODS:
                return getattr(self._real, method)(**kwargs)
            if method == "batchUpdate":
                return _Request(lambda *a, **k: self._policy.batch_update(kwargs))
            return _Request(lambda *a, **k: (_ for _ in ()).throw(FormatChange(f"unknown request {method!r}")))

        return call


class ShadowService:
    """Wraps a Sheets service: reads pass through, writes are judged and never sent."""

    def __init__(self, real, policy: Policy):
        self._real, self._policy = real, policy

    def spreadsheets(self):
        return _Spreadsheets(self._real.spreadsheets(), self._policy)


def _argv_option(engine_argv: Sequence[str], name: str, default: str | None = None) -> str | None:
    for idx, item in enumerate(engine_argv):
        if item == name and idx + 1 < len(engine_argv):
            return engine_argv[idx + 1]
        if item.startswith(name + "="):
            return item.split("=", 1)[1]
    return default


def engine_sheets(engine_argv: list) -> tuple[str | None, list[str]]:
    """Spreadsheet ID and the worksheets this command may fill, read from its own options."""
    sheets = [_argv_option(engine_argv, "--cvt-sheet", "CVT_Import") or "CVT_Import"]
    for flag in ("--ib-cabling-sheet", "--eth-cabling-sheet"):
        val = _argv_option(engine_argv, flag)
        if val:
            sheets.append(val)
    return _argv_option(engine_argv, "--spreadsheet-id"), sheets


def _replace_argv_option(engine_argv: Sequence[str], name: str, new_value: str) -> list[str]:
    updated = list(engine_argv)
    for idx, item in enumerate(updated):
        if item == name and idx + 1 < len(updated):
            updated[idx + 1] = new_value
            return updated
        if item.startswith(name + "="):
            updated[idx] = f"{name}={new_value}"
            return updated
    updated.extend([name, new_value])
    return updated


def document_from_service(service, spreadsheet_id: str) -> Document:
    meta = service.spreadsheets().get(
        spreadsheetId=spreadsheet_id, fields="sheets.properties(sheetId,title)"
    ).execute()
    sheets = {s["properties"]["title"]: s["properties"].get("sheetId") for s in meta.get("sheets", [])}

    def first_cell(title: str) -> str:
        quoted = "'" + title.replace("'", "''") + "'"
        rows = (
            service.spreadsheets().values().get(spreadsheetId=spreadsheet_id, range=f"{quoted}!A1")
            .execute().get("values", [])
        )
        return str(rows[0][0]) if rows and rows[0] else ""

    doc: Document | None = None

    def header_cells(title: str) -> list[str]:
        assert doc is not None
        h_row = doc.header_row(title)
        quoted = "'" + title.replace("'", "''") + "'"
        rows = (
            service.spreadsheets().values().get(spreadsheetId=spreadsheet_id, range=f"{quoted}!{h_row}:{h_row}")
            .execute().get("values", [])
        )
        return [str(cell) for cell in rows[0]] if rows else []

    doc = Document(sheets, first_cell, header_cells)
    return doc


def google_service(
    credentials: Path,
    *,
    proxy_url: str | None = None,
    scopes: Sequence[str] | None = None,
    timeout: int = 600,
):
    """Build a Google Sheets v4 client supporting optional `http://`, `socks5://`, or `socks5h://` proxy."""
    from google.oauth2 import service_account
    from googleapiclient.discovery import build

    eff_scopes = list(scopes) if scopes is not None else [READ_ONLY_SCOPE]
    creds = service_account.Credentials.from_service_account_file(str(credentials), scopes=eff_scopes)
    if not proxy_url:
        return build("sheets", "v4", cache_discovery=False, credentials=creds)

    import google_auth_httplib2
    import httplib2

    proxy_error = (
        "google_proxy must be an http://, socks5:// or socks5h:// proxy URL "
        "with a valid host and port (1-65535), without a path, query or fragment"
    )
    try:
        parsed = urlsplit(proxy_url)
        port = parsed.port
        if (
            parsed.scheme not in {"http", "socks5", "socks5h"}
            or not parsed.hostname
            or parsed.path not in {"", "/"}
            or parsed.query
            or parsed.fragment
            or "\\" in proxy_url
            or any(ch.isspace() for ch in proxy_url)
            or parsed.netloc.endswith(":")
            or (port is not None and not 1 <= port <= 65535)
        ):
            raise ValueError(proxy_error)
    except ValueError:
        raise ValueError(proxy_error) from None

    proxy_info = httplib2.ProxyInfo(
        proxy_type=(
            httplib2.socks.PROXY_TYPE_HTTP
            if parsed.scheme == "http"
            else httplib2.socks.PROXY_TYPE_SOCKS5
        ),
        proxy_host=parsed.hostname,
        proxy_port=port if port is not None else (80 if parsed.scheme == "http" else 1080),
        proxy_rdns=parsed.scheme != "socks5",
        proxy_user=unquote(parsed.username) if parsed.username else None,
        proxy_pass=unquote(parsed.password) if parsed.password else None,
    )
    authorized_http = google_auth_httplib2.AuthorizedHttp(
        creds, http=httplib2.Http(proxy_info=proxy_info, timeout=timeout)
    )
    return build("sheets", "v4", http=authorized_http, cache_discovery=False)


def shadow_run(engine_argv: list, service_factory: Callable | None = None, runner: Path = RUNNER) -> dict:
    """Run the engine's `main()` once with writes intercepted."""
    try:
        assert_allowed_engine_argv(engine_argv)
    except FormatChange as change:
        return {"ok": False, "changes": [str(change)]}

    import googleapiclient.discovery as discovery
    from google.oauth2 import service_account

    spreadsheet_id, data_sheets = engine_sheets(engine_argv)
    requested_import = _argv_option(engine_argv, "--cvt-sheet", "CVT_Import") or "CVT_Import"
    resolved_import = requested_import
    effective_argv = list(engine_argv)
    temp_dir_ctx: tempfile.TemporaryDirectory[str] | None = None

    # Pre-resolve dual template import sheet names (`LLDPQ_Import` <-> `LLDPQ_Import_GS`,
    # `CVT_Import_GMI` <-> `CVT_Import_GS`) before `engine.main()` parses `sys.argv`.
    if spreadsheet_id and requested_import.casefold() in IMPORT_SHEET_SIBLINGS:
        probe_service = None
        if service_factory is not None:
            probe_service = service_factory(None)
        else:
            cred_opt = _argv_option(engine_argv, "--credentials")
            proxy_opt = _argv_option(engine_argv, "--google-proxy")
            if cred_opt and Path(cred_opt).is_file():
                probe_service = google_service(Path(cred_opt), proxy_url=proxy_opt)
        if probe_service is not None:
            meta = probe_service.spreadsheets().get(
                spreadsheetId=spreadsheet_id, fields="sheets.properties(sheetId,title)"
            ).execute()
            by_title = {
                s["properties"]["title"].casefold(): s["properties"]["title"]
                for s in meta.get("sheets", [])
            }
            resolved_import = resolve_import_sheet_for_document(by_title, requested_import)
            if resolved_import != requested_import:
                effective_argv = _replace_argv_option(effective_argv, "--cvt-sheet", resolved_import)
                data_sheets = [resolved_import if s == requested_import else s for s in data_sheets]
                inst_cfg = _argv_option(effective_argv, "--instances-config") or _argv_option(
                    effective_argv, "--instance-config"
                )
                if inst_cfg and Path(inst_cfg).is_file():
                    inst_doc = json.loads(Path(inst_cfg).read_text(encoding="utf-8"))
                    for entry in inst_doc.get("instances", []):
                        if isinstance(entry, dict) and entry.get("cvt_sheet") == requested_import:
                            entry["cvt_sheet"] = resolved_import
                    temp_dir_ctx = tempfile.TemporaryDirectory(prefix=".shadow-inst-")
                    patched_inst = Path(temp_dir_ctx.name) / "instances.json"
                    patched_inst.write_text(json.dumps(inst_doc, ensure_ascii=False), encoding="utf-8")
                    flag_used = "--instances-config" if _argv_option(effective_argv, "--instances-config") else "--instance-config"
                    effective_argv = _replace_argv_option(effective_argv, flag_used, str(patched_inst))

    real_build = discovery.build
    state: dict[str, Policy] = {}
    credentials_class = service_account.Credentials
    real_from_file = credentials_class.__dict__["from_service_account_file"]
    real_from_info = credentials_class.__dict__["from_service_account_info"]

    def read_only_file(cls, filename, **kwargs):
        kwargs["scopes"] = [READ_ONLY_SCOPE]
        return real_from_file.__func__(cls, filename, **kwargs)

    def read_only_info(cls, info, **kwargs):
        kwargs["scopes"] = [READ_ONLY_SCOPE]
        return real_from_info.__func__(cls, info, **kwargs)

    credentials_class.from_service_account_file = classmethod(read_only_file)
    credentials_class.from_service_account_info = classmethod(read_only_info)

    def shadow_build(*args, **kwargs):
        service = real_build(*args, **kwargs)
        if service_factory is not None:
            service = service_factory(service)
        policy = Policy(document_from_service(service, spreadsheet_id), data_sheets)
        state["policy"] = policy
        return ShadowService(service, policy)

    discovery.build = shadow_build
    saved_argv = sys.argv
    sys.argv = [str(runner), *effective_argv]
    try:
        spec = importlib.util.spec_from_file_location("cabletracker_runner_shadow", runner)
        engine = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = engine
        spec.loader.exec_module(engine)
        try:
            code = engine.main()
        except SystemExit as exc:
            code = exc.code
        policy = state.get("policy")
        allowed = policy.allowed if policy else []
        if code == 0:
            rep = {
                "ok": True,
                "verdict": "engine finished without a data write",
                "allowed": allowed,
                "resolved_import_sheet": resolved_import,
            }
            if policy and policy.exemptions:
                rep["exemptions"] = policy.exemptions
            return rep
        return {
            "ok": False,
            "error": (
                f"engine exited {code} before writing data "
                "(command rejected or document unreadable; was the engine updated?)"
            ),
        }
    except ShadowFinished:
        policy = state["policy"]
        rep = {
            "ok": True,
            "verdict": "preparation leaves the format unchanged",
            "allowed": policy.allowed,
            "resolved_import_sheet": resolved_import,
        }
        if policy.exemptions:
            rep["exemptions"] = policy.exemptions
        return rep
    except FormatChange as change:
        return {"ok": False, "changes": [str(change)]}
    finally:
        sys.argv = saved_argv
        discovery.build = real_build
        credentials_class.from_service_account_file = real_from_file
        credentials_class.from_service_account_info = real_from_info
        if temp_dir_ctx is not None:
            temp_dir_ctx.cleanup()


def snapshot(service, spreadsheet_id: str) -> dict:
    """Worksheet titles and header rows (timestamp title row values reduced to their `'... at:'` prefix)."""
    document = document_from_service(service, spreadsheet_id)
    result = {"worksheets": sorted(document.by_title.values()), "headers": {}}
    for title in result["worksheets"]:
        header = document.header_row(title)
        quoted = "'" + title.replace("'", "''") + "'"
        rows = (
            service.spreadsheets().values().get(spreadsheetId=spreadsheet_id, range=f"{quoted}!1:{header}")
            .execute().get("values", [])
        )
        rows = [[str(cell) for cell in row] for row in rows]
        if header == 2 and rows and rows[0]:
            ts_match = TIMESTAMP_TITLE.match(rows[0][0])
            if ts_match:
                rows[0] = [ts_match.group(0)] + rows[0][1:]
        result["headers"][title] = rows
    return result


def snapshot_changes(before: dict, after: dict) -> list[str]:
    changes: list[str] = []
    added = sorted(set(after["worksheets"]) - set(before["worksheets"]))
    removed = sorted(set(before["worksheets"]) - set(after["worksheets"]))
    changes += [f"worksheet added: {title!r}" for title in added]
    changes += [f"worksheet removed: {title!r}" for title in removed]
    for title in before["worksheets"]:
        if title not in after["headers"]:
            continue
        b_rows = before["headers"].get(title, [])
        a_rows = after["headers"].get(title, [])
        if b_rows == a_rows:
            continue
        if (
            title.casefold() in IMPORT_SHEET_NAMES
            and len(b_rows) == len(a_rows)
            and len(b_rows) in {1, 2}
            and b_rows[:-1] == a_rows[:-1]
            and is_valid_legacy_audit_header_append(b_rows[-1], a_rows[-1])
        ):
            continue
        changes.append(f"header rows of {title!r} changed")
    return changes


def build_parser() -> argparse.ArgumentParser:
    try:
        from tools import cli_args
        parser = cli_args.create_parser(
            description="Read-only check that a CableTracker run does not change the Issue Tracker format.",
        )
    except ImportError:
        parser = argparse.ArgumentParser(
            description="Read-only check that a CableTracker run does not change the Issue Tracker format.",
            allow_abbrev=False,
        )
    parser.add_argument(
        "--credentials",
        type=Path,
        required=True,
        help=(
            "指定 Google Service Account 密钥文件路径（如项目目录下的 cre.json）。"
            " 取值格式：可读 JSON 密钥文件路径。"
            " 默认行为：必填项，无默认值。"
            " 约束：仅以只读 spreadsheets.readonly 权限用于格式预检与快照对比，绝不打印密钥内容。"
        ),
    )
    parser.add_argument(
        "--engine-command-json",
        type=Path,
        help=(
            "指定存放待执行引擎命令行参数列表的 JSON 文件路径（影子模式预检）。"
            " 取值格式：包含字符串数组的 JSON 文件路径。"
            " 默认行为：未指定时须提供 --compare-snapshot。"
            " 约束：所有写操作均在内存层拦截判定，零真实写入。"
        ),
    )
    parser.add_argument(
        "--snapshot",
        type=Path,
        help=(
            "指定真实同步前保存工作表名称与表头行快照的 JSON 输出路径。"
            " 取值格式：可写文件路径。"
            " 默认行为：未指定时不落盘前置快照。"
            " 约束：配合 --engine-command-json 使用，供同步后 --compare-snapshot 复核。"
        ),
    )
    parser.add_argument(
        "--spreadsheet-id",
        help=(
            "指定目标 Google Spreadsheet 文档 ID（用于 --compare-snapshot 模式）。"
            " 取值格式：20～128 位文档 ID 字符串。"
            " 默认行为：影子模式下从 --engine-command-json 自动提取。"
            " 约束：使用 --compare-snapshot 时必须显式提供。"
        ),
    )
    parser.add_argument(
        "--compare-snapshot",
        type=Path,
        help=(
            "指定同步前保存的表头快照文件路径，对比当前线上文档结构与表头是否未被篡改。"
            " 取值格式：可读快照 JSON 文件路径。"
            " 默认行为：未指定时执行 --engine-command-json 影子预检。"
            " 约束：需配合 --spreadsheet-id 使用；发现格式变更返回退出码 3。"
        ),
    )
    parser.add_argument(
        "--google-proxy",
        help=(
            "指定访问 Google 鉴权与 Sheets API 的可选 HTTP/SOCKS5 代理 URL。"
            " 取值格式：http://、socks5:// 或 socks5h:// 代理地址。"
            " 默认行为：未指定时直连（或沿用 --engine-command-json 中的 --google-proxy）。"
            " 约束：错误信息与日志中自动脱敏代理凭据。"
        ),
    )
    return parser


def main(argv: Iterable[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        if args.compare_snapshot is not None:
            if not args.spreadsheet_id:
                raise ValueError("--compare-snapshot needs --spreadsheet-id")
            before = json.loads(args.compare_snapshot.read_text(encoding="utf-8"))
            svc = google_service(args.credentials, proxy_url=args.google_proxy)
            changes = snapshot_changes(before, snapshot(svc, args.spreadsheet_id))
            print(json.dumps({"ok": not changes, "changes": changes}, ensure_ascii=False))
            return 0 if not changes else 3
        if args.engine_command_json is None:
            raise ValueError("give --engine-command-json or --compare-snapshot")
        engine_argv = json.loads(args.engine_command_json.read_text(encoding="utf-8"))
        if not isinstance(engine_argv, list) or not all(isinstance(item, str) for item in engine_argv):
            raise ValueError("engine command must be a JSON list of strings")
        eff_proxy = args.google_proxy or _argv_option(engine_argv, "--google-proxy")
        if args.snapshot is not None:
            spreadsheet_id, _sheets = engine_sheets(engine_argv)
            svc = google_service(args.credentials, proxy_url=eff_proxy)
            args.snapshot.write_text(
                json.dumps(snapshot(svc, spreadsheet_id), ensure_ascii=False),
                encoding="utf-8",
            )
        report = shadow_run(engine_argv)
    except Exception as exc:  # failure class + redacted message only; never a credential value
        safe_msg = redact_secrets(str(exc))[:300]
        print(json.dumps({"ok": False, "error": f"{type(exc).__name__}: {safe_msg}"}))
        return 2
    print(json.dumps(report, ensure_ascii=False))
    if report.get("changes"):
        return 3
    return 0 if report.get("ok") else 2


if __name__ == "__main__":
    raise SystemExit(main())
