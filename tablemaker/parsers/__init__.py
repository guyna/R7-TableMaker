"""Export-type parsers and auto-detection."""

from __future__ import annotations

import csv
import logging
from typing import Callable

from tablemaker.config import get_display_timezone
from tablemaker.helpers import format_time, time_header
from tablemaker.logutil import log
from tablemaker.parsers.ad import parse_ad_group_add
from tablemaker.parsers.forti import parse_forti_failed
from tablemaker.parsers.m365 import parse_m365_failed
from tablemaker.parsers.sharepoint import parse_sharepoint_file
from tablemaker.helpers import row_view

ParserFn = Callable[[dict], dict | None]

# name -> (parser, headers) — Time header is rewritten for display TZ after parse
TABLE_TYPES: dict[str, tuple[ParserFn, list[str]]] = {
    "AD Group Additions": (
        parse_ad_group_add,
        ["Time (UTC)", "Added By", "Added Member", "Group"],
    ),
    "M365 Failed Logins": (
        parse_m365_failed,
        ["Time (UTC)", "User", "Source IP", "Country", "Error"],
    ),
    "FortiGate VPN Failed Logins": (
        parse_forti_failed,
        ["Time (UTC)", "User", "Source IP", "Country"],
    ),
    "SharePoint File Activity": (
        parse_sharepoint_file,
        ["Time (UTC)", "User", "Source IP", "Operation", "File", "Site"],
    ),
}


class ParseResult:
    def __init__(self, kind, headers, records, duplicates=0, runners_up=None):
        self.kind = kind
        self.headers = list(headers)
        self.records = records
        self.duplicates = duplicates
        # [(kind, count), ...] other types that also matched
        self.runners_up = runners_up or []


def _dedupe(recs: list) -> tuple[list, int]:
    dupes = 0
    if not any(r.get("_id") for r in recs):
        return recs, 0
    seen, unique = set(), []
    for r in recs:
        key = r.get("_id")
        if key and key in seen:
            dupes += 1
            continue
        if key:
            seen.add(key)
        unique.append(r)
    return unique, dupes


def apply_display_timezone(result: ParseResult, tz_name: str | None = None) -> ParseResult:
    """Rewrite Time column from stored `_time_utc` into the configured display zone."""
    if not result.kind:
        return result
    tz_name = tz_name or get_display_timezone()
    new_header = time_header(tz_name)
    old = next((h for h in result.headers if h.startswith("Time")), "Time (UTC)")
    for r in result.records:
        utc = r.get("_time_utc") or r.get("Time (UTC)") or r.get(old) or ""
        if utc and "T" not in str(utc) and " " in str(utc):
            utc_for_parse = f"{str(utc).replace(' ', 'T')}+00:00"
        else:
            utc_for_parse = utc
        display = format_time(utc_for_parse, tz_name=tz_name) if utc else ""
        # drop any previous Time* display keys except we rewrite below
        for key in list(r):
            if key.startswith("Time"):
                r.pop(key, None)
        r[new_header] = display
    result.headers = [new_header if h == old or h.startswith("Time") else h for h in result.headers]
    # de-dupe headers if multiple Time* were present
    seen: set[str] = set()
    cleaned: list[str] = []
    for h in result.headers:
        if h in seen:
            continue
        seen.add(h)
        cleaned.append(h)
    result.headers = cleaned
    return result


def parse_file(path: str, preferred_kind: str | None = None) -> ParseResult:
    """Load a Rapid7 CSV, auto-detect type, dedupe, apply display timezone."""
    log("Parsing file: %s (preferred=%s)", path, preferred_kind)
    with open(path, newline="", encoding="utf-8-sig", errors="replace") as fh:
        views = [row_view(r) for r in csv.DictReader(fh)]
    log("Loaded %d CSV rows", len(views))

    # Score matchers; keep only the winning record list to limit peak memory
    best_kind = None
    best_headers: list[str] = []
    best_recs: list = []
    best_count = -1
    runners: list[tuple[str, int]] = []

    for kind, (parser, headers) in TABLE_TYPES.items():
        if preferred_kind and kind != preferred_kind:
            # Still count others for runners_up without retaining rows
            n = sum(1 for v in views if parser(v) is not None)
            log("Matcher %-28s -> %d rows", kind, n)
            if n:
                runners.append((kind, n))
            continue
        recs = [r for r in (parser(v) for v in views) if r]
        log("Matcher %-28s -> %d rows", kind, len(recs))
        if not recs:
            continue
        if preferred_kind == kind or len(recs) > best_count:
            if best_kind and best_kind != kind:
                runners.append((best_kind, best_count))
            best_kind, best_headers, best_recs, best_count = kind, headers, recs, len(recs)
        else:
            runners.append((kind, len(recs)))

    if preferred_kind and best_kind is None:
        # preferred type matched nothing — fall back to auto
        return parse_file(path, preferred_kind=None)

    if best_kind is None:
        log("No supported events found in %s", path, level=logging.WARNING)
        return ParseResult(None, [], [])

    runners_up = [(k, n) for k, n in runners if n]
    runners_up.sort(key=lambda t: t[1], reverse=True)
    recs, dupes = _dedupe(best_recs)
    for r in recs:
        r.pop("_id", None)
    recs.sort(key=lambda r: r.get("_time_utc") or r.get("Time (UTC)", ""))
    log(
        "Selected kind=%s rows=%d dupes_removed=%d runners_up=%s",
        best_kind,
        len(recs),
        dupes,
        runners_up,
    )
    result = ParseResult(best_kind, best_headers, recs, dupes, runners_up)
    return apply_display_timezone(result)
