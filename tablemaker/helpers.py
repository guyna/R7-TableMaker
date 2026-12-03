"""Shared CSV / JSON / time helpers."""

from __future__ import annotations

import re
import sys
from datetime import datetime, timezone
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

# SIEM exports can contain very large cells (full JSON message)
try:
    import csv

    csv.field_size_limit(sys.maxsize)
except OverflowError:
    import csv

    csv.field_size_limit(2**31 - 1)


def flatten(obj: Any, prefix: str = "json.") -> dict:
    """{'a': {'b': 1}} -> {'json.a.b': 1}; lists keep an indexed path."""
    out: dict = {}
    if isinstance(obj, dict):
        for k, v in obj.items():
            out.update(flatten(v, f"{prefix}{k}."))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            out.update(flatten(v, f"{prefix}{i}."))
    elif prefix:
        out[prefix[:-1]] = obj
    return out


def row_view(row: dict) -> dict:
    """Merge the flat CSV columns with the flattened JSON in the 'message' column."""
    import json

    merged: dict = {}
    raw = row.get("message", "")
    if raw:
        try:
            msg = json.loads(raw)
            if isinstance(msg, dict):
                merged.update(flatten(msg))
        except (json.JSONDecodeError, TypeError):
            pass
    for k, v in row.items():
        if k and v not in (None, "") and not merged.get(k):
            merged[k] = v
    return merged


def g(v: dict, *keys: str) -> str:
    """First non-empty value among the given keys."""
    for k in keys:
        val = v.get(k)
        if val not in (None, "", "-"):
            return str(val).strip()
    return ""


def cn_from_dn(dn: str) -> str:
    """'CN=Oscar Ortiz,OU=...,DC=...' -> 'Oscar Ortiz'. Returns input if not a DN."""
    if not dn or dn.strip() == "-":
        return ""
    m = re.match(r"\s*CN=((?:\\,|[^,])+)", dn, re.IGNORECASE)
    return m.group(1).replace("\\,", ",").strip() if m else dn.strip()


def _parse_dt(value) -> datetime | None:
    if value in (None, ""):
        return None
    try:
        s = str(value).strip()
        if s.isdigit():
            return datetime.fromtimestamp(int(s) / 1000, tz=timezone.utc)
        s = s.replace("Z", "+00:00")
        s = re.sub(r"(\.\d{6})\d+", r"\1", s)  # Windows writes 7-9 fraction digits
        dt = datetime.fromisoformat(s)
        return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
    except (ValueError, OSError, OverflowError):
        return None


def format_time(value, tz_name: str = "UTC") -> str:
    """Accepts ISO-8601 or epoch ms; returns 'YYYY-MM-DD HH:MM:SS' in tz_name."""
    dt = _parse_dt(value)
    if dt is None:
        return "" if value in (None, "") else str(value)
    try:
        if tz_name and tz_name.upper() != "UTC":
            dt = dt.astimezone(ZoneInfo(tz_name))
        else:
            dt = dt.astimezone(timezone.utc)
    except ZoneInfoNotFoundError:
        dt = dt.astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def time_header(tz_name: str = "UTC") -> str:
    if not tz_name or tz_name.upper() == "UTC":
        return "Time (UTC)"
    return f"Time ({tz_name})"


def join_domain(domain: str, name: str) -> str:
    domain, name = (domain or "").strip(), (name or "").strip()
    if domain and name and domain != "-":
        return f"{domain}\\{name}"
    return name


def kv(text: str, key: str) -> str:
    """Extract key=\"value\" or key=value from a FortiGate log line."""
    if not text:
        return ""
    m = re.search(rf'(?:^|\s){re.escape(key)}="([^"]*)"', text) or re.search(
        rf"(?:^|\s){re.escape(key)}=(\S+)", text
    )
    return m.group(1) if m else ""


def time_of(v: dict, tz_name: str = "UTC") -> str:
    return format_time(
        g(
            v,
            "json.timestamp",
            "timestamp",
            "json.source_json.System.TimeCreated.SystemTime",
        ),
        tz_name=tz_name,
    )


def notify_error(title: str, message: str) -> None:
    """Show an error even when the windowed EXE has no console."""
    if sys.stdout and not getattr(sys, "frozen", False):
        print(f"{title}: {message}", file=sys.stderr)
        return
    try:
        import ctypes

        ctypes.windll.user32.MessageBoxW(None, message, title, 0x10)
    except Exception:  # noqa: BLE001
        pass

