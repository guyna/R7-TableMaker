"""
Table Maker
-----------
Turns Rapid7 InsightIDR CSV exports into clean tables for SOC reports.
The export type is detected automatically:

  * AD group additions (4728 / 4732 / 4756)
        Time (UTC) | Added By | Added Member | Group
  * Microsoft 365 failed logins
        Time (UTC) | User | Source IP | Country | Error
  * FortiGate SSL-VPN failed logins
        Time (UTC) | User | Source IP | Country
  * SharePoint / OneDrive file activity
        Time (UTC) | User | Source IP | Operation | File | Site

Login / file tables with Source IP can be enriched with AbuseIPDB (score + country).
Any loaded table can be summarized for a SOC report via Groq (one paragraph).

API keys live in config.ini next to the EXE (see dist/config.ini).
Debug log: tablemaker.log next to the EXE.

Usage:
    GUI : double-click TableMaker.exe (or drag a CSV onto it)
    CLI : TableMaker.exe input.csv -o output.csv [--abuseipdb] [--ai-summary]
"""

from __future__ import annotations

import argparse
import configparser
import csv
import html
import ipaddress
import json
import logging
import os
import re
import sys
import threading
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from typing import Any
from urllib.parse import unquote

APP_NAME = "Table Maker"
EXE_NAME = "TableMaker"

# SIEM exports can contain very large cells (full JSON message)
try:
    csv.field_size_limit(sys.maxsize)
except OverflowError:
    csv.field_size_limit(2**31 - 1)


# --------------------------------------------------------------------------- #
# Paths / config
# --------------------------------------------------------------------------- #
USER_AGENT = "TableMaker/1.0 (+https://localhost; SOC helper)"
DEFAULT_GROQ_MODEL = "qwen/qwen3.8-27b"
GROQ_MODEL_FALLBACKS = (
    "qwen/qwen3.8-27b",
    "openai/gpt-oss-20b",
    "openai/gpt-oss-120b",
)


def app_dir() -> str:
    if getattr(sys, "frozen", False):
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.abspath(__file__))


def config_path() -> str:
    return os.path.join(app_dir(), "config.ini")


def abuse_cache_path() -> str:
    return os.path.join(app_dir(), "abuseipdb_cache.json")


def legacy_key_path() -> str:
    return os.path.join(app_dir(), "abuseipdb_key.txt")


DEFAULT_CONFIG = f"""\
; Table Maker configuration — keep next to TableMaker.exe
; Prefer environment variables when available:
;   ABUSEIPDB_API_KEY, GROQ_API_KEY

[api_keys]
abuseipdb =
groq =

[abuseipdb]
; Max parallel lookups (free tier is rate-limited)
max_workers = 4
; Disk cache age for IP scores (days)
cache_days = 7

[groq]
; OpenAI-compatible chat model on Groq
model = {DEFAULT_GROQ_MODEL}
max_rows = 200

[logging]
; DEBUG / INFO / WARNING / ERROR — written to tablemaker.log
level = INFO
"""


def log_path() -> str:
    return os.path.join(app_dir(), "tablemaker.log")


_logger: logging.Logger | None = None
_logger_lock = threading.Lock()


def get_logger() -> logging.Logger:
    global _logger
    if _logger is not None:
        return _logger
    with _logger_lock:
        if _logger is not None:
            return _logger
        cfg = configparser.ConfigParser(interpolation=None)
        try:
            cfg.read(config_path(), encoding="utf-8")
        except (OSError, configparser.Error):
            pass
        level_name = (cfg.get("logging", "level", fallback="INFO") or "INFO").upper()
        level = getattr(logging, level_name, logging.INFO)

        logger = logging.getLogger("tablemaker")
        logger.setLevel(level)
        logger.handlers.clear()
        logger.propagate = False
        try:
            handler = RotatingFileHandler(
                log_path(), maxBytes=2_000_000, backupCount=3, encoding="utf-8"
            )
            handler.setFormatter(
                logging.Formatter("%(asctime)s [%(levelname)s] %(message)s")
            )
            logger.addHandler(handler)
        except OSError:
            handler = logging.StreamHandler(sys.stderr)
            handler.setFormatter(
                logging.Formatter("%(asctime)s [%(levelname)s] %(message)s")
            )
            logger.addHandler(handler)
        _logger = logger
        logger.info("---- Table Maker start ----")
        logger.info("app_dir=%s frozen=%s", app_dir(), getattr(sys, "frozen", False))
        logger.info("config=%s log=%s", config_path(), log_path())
        return logger


def log(msg: str, *args: Any, level: int = logging.INFO) -> None:
    get_logger().log(level, msg, *args)


def log_exception(msg: str, exc: BaseException | None = None) -> None:
    get_logger().error("%s\n%s", msg, traceback.format_exc() if exc is None else "".join(
        traceback.format_exception(type(exc), exc, exc.__traceback__)
    ))


def ensure_config() -> str:
    """Create a default config.ini beside the app if missing. Returns path."""
    path = config_path()
    if not os.path.isfile(path):
        try:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(DEFAULT_CONFIG)
        except OSError:
            pass
    return path


def load_config() -> configparser.ConfigParser:
    ensure_config()
    cfg = configparser.ConfigParser(interpolation=None)
    try:
        cfg.read(config_path(), encoding="utf-8")
    except (OSError, configparser.Error):
        pass
    if "api_keys" not in cfg:
        cfg["api_keys"] = {}
    if "abuseipdb" not in cfg:
        cfg["abuseipdb"] = {}
    if "groq" not in cfg:
        cfg["groq"] = {}
    if "logging" not in cfg:
        cfg["logging"] = {"level": "INFO"}
    return cfg


def _clean_key(value: str) -> str:
    key = (value or "").strip()
    if len(key) >= 2 and key[0] == key[-1] and key[0] in ("'", '"'):
        key = key[1:-1].strip()
    return key


def get_api_key(name: str) -> str:
    """Resolve API key: env var → config.ini → legacy abuseipdb_key.txt."""
    env_map = {
        "abuseipdb": "ABUSEIPDB_API_KEY",
        "groq": "GROQ_API_KEY",
    }
    env = _clean_key(os.environ.get(env_map.get(name, ""), ""))
    if env:
        return env
    cfg = load_config()
    key = _clean_key(cfg.get("api_keys", name, fallback="") or "")
    if key:
        return key
    if name == "abuseipdb":
        try:
            with open(legacy_key_path(), encoding="utf-8") as fh:
                return _clean_key(fh.read())
        except OSError:
            return ""
    return ""


def save_api_key(name: str, key: str) -> None:
    cfg = load_config()
    if "api_keys" not in cfg:
        cfg["api_keys"] = {}
    cfg["api_keys"][name] = _clean_key(key)
    with open(config_path(), "w", encoding="utf-8") as fh:
        cfg.write(fh)


def mask_key(key: str) -> str:
    key = _clean_key(key)
    if len(key) <= 8:
        return "***"
    return f"{key[:4]}…{key[-4:]}"


def http_json(url: str, *, headers: dict | None = None, data: bytes | None = None, timeout: int = 30) -> Any:
    """GET/POST JSON with a browser-like User-Agent (Groq sits behind Cloudflare)."""
    hdrs = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=data, headers=hdrs, method="POST" if data is not None else "GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.load(resp)
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"HTTP {e.code} from {urllib.parse.urlparse(url).netloc}: {body[:500]}") from e


# --------------------------------------------------------------------------- #
# Generic helpers
# --------------------------------------------------------------------------- #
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


def format_time(value) -> str:
    """Accepts ISO-8601 string or epoch milliseconds; returns 'YYYY-MM-DD HH:MM:SS' (UTC)."""
    if value in (None, ""):
        return ""
    try:
        s = str(value).strip()
        if s.isdigit():
            dt = datetime.fromtimestamp(int(s) / 1000, tz=timezone.utc)
        else:
            s = s.replace("Z", "+00:00")
            s = re.sub(r"(\.\d{6})\d+", r"\1", s)  # Windows writes 7-9 fraction digits
            dt = datetime.fromisoformat(s)
            dt = dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
        return dt.strftime("%Y-%m-%d %H:%M:%S")
    except (ValueError, OSError, OverflowError):
        return str(value)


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


def time_of(v: dict) -> str:
    return format_time(
        g(
            v,
            "json.timestamp",
            "timestamp",
            "json.source_json.System.TimeCreated.SystemTime",
        )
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


# --------------------------------------------------------------------------- #
# Parsers — each returns a record dict for a matching row, or None
# --------------------------------------------------------------------------- #
AD_ADD_CODES = {"4728", "4732", "4756"}


def parse_ad_group_add(v: dict):
    # Rapid7 exports vary: legacy eventCode/eventData vs System.EventID/EventData
    code = g(
        v,
        "json.source_json.eventCode",
        "json.windows_event_code",
        "json.source_json.System.EventID",
        "windows_event_code",
    )
    action = g(v, "json.action", "action")
    if code not in AD_ADD_CODES and action != "MEMBER_ADDED_TO_SECURITY_GROUP":
        return None

    member = (
        cn_from_dn(
            g(
                v,
                "json.source_json.EventData.MemberName",
                "json.source_json.eventData.MemberName",
            )
        )
        or g(
            v,
            "json.source_json.EventData.MemberSid",
            "json.source_json.eventData.MemberSid",
        )
        or cn_from_dn(g(v, "json.target_user", "json.target_account", "target_user", "target_account"))
    )
    added_by = join_domain(
        g(
            v,
            "json.source_json.EventData.SubjectDomainName",
            "json.source_json.eventData.SubjectDomainName",
        ),
        g(
            v,
            "json.source_json.EventData.SubjectUserName",
            "json.source_json.eventData.SubjectUserName",
        ),
    ) or g(v, "json.source_user", "json.source_account", "source_user", "source_account")
    group = join_domain(
        g(
            v,
            "json.source_json.EventData.TargetDomainName",
            "json.source_json.eventData.TargetDomainName",
            "json.group_domain",
            "group_domain",
        ),
        g(
            v,
            "json.source_json.EventData.TargetUserName",
            "json.source_json.eventData.TargetUserName",
            "json.group",
            "group",
        ),
    )
    event_id = g(
        v,
        "json.source_json.System.EventRecordID",
        "json.source_json.eventData.EventRecordID",
        "json.entry_id",
        "entry_id",
    )
    return {
        "_id": event_id or f"{time_of(v)}|{added_by}|{member}|{group}",
        "Time (UTC)": time_of(v),
        "Added By": added_by,
        "Added Member": member,
        "Group": group,
    }


def _is_m365(v: dict) -> bool:
    """Azure AD / Entra sign-in style events only (not SharePoint file audit)."""
    op = g(v, "json.source_json.Operation")
    if op.startswith("UserLogin") or g(v, "json.source_json.LogonError"):
        return True
    workload = g(v, "json.source_json.Workload")
    return workload in {"AzureActiveDirectory", "AzureActiveDirectorySts"} and (
        g(v, "json.result").upper().startswith("FAIL") or "Login" in op
    )


def parse_m365_failed(v: dict):
    if not _is_m365(v):
        return None
    op = g(v, "json.source_json.Operation")
    result = g(v, "json.result").upper()
    failed = op == "UserLoginFailed" or result.startswith("FAIL")
    if not failed:
        return None
    err = g(v, "json.source_json.LogonError")
    num = g(v, "json.source_json.ErrorNumber")
    if err and num and num not in err:
        err = f"{err} ({num})"
    return {
        "_id": g(v, "json.source_json.Id", "json.entry_id"),
        "Time (UTC)": time_of(v),
        "User": g(v, "json.account", "json.source_json.UserId", "json.user"),
        "Source IP": g(v, "json.source_ip", "json.source_json.ClientIP"),
        "Country": g(v, "json.geoip_country_code", "json.geoip_country_name"),
        "Error": err or num or result,
    }


def _forti_line(v: dict) -> str:
    return g(v, "json.source_data")


def _is_forti(v: dict) -> bool:
    line = _forti_line(v)
    return bool(line) and ("devname=" in line or "tunneltype=" in line or "logdesc=" in line)


def parse_forti_failed(v: dict):
    if not _is_forti(v):
        return None
    line = _forti_line(v)
    result = g(v, "json.result").upper()
    action = kv(line, "action")
    failed = result.startswith("FAIL") or "fail" in action.lower() or kv(line, "status") == "failure"
    if not failed:
        return None
    user = g(v, "json.account", "json.user") or kv(line, "user")
    ip = g(v, "json.source_ip") or kv(line, "remip") or kv(line, "srcip")
    return {
        "_id": g(v, "json.entry_id") or f"{time_of(v)}|{user}|{ip}|{action}",
        "Time (UTC)": time_of(v),
        "User": user,
        "Source IP": ip,
        "Country": g(v, "json.geoip_country_code", "json.geoip_country_name") or kv(line, "srccountry"),
    }


def _short_file_name(object_id: str, zip_name: str = "") -> str:
    label = ""
    if object_id:
        path = unquote(object_id.split("?", 1)[0]).rstrip("/")
        label = path.rsplit("/", 1)[-1] if "/" in path else path
    if zip_name and label:
        return f"{label} [{zip_name}]"
    return label or zip_name


def parse_sharepoint_file(v: dict):
    """SharePoint / OneDrive file & folder audit (FileDownloaded, FileUploaded, ...)."""
    workload = g(v, "json.source_json.Workload")
    event_source = g(v, "json.source_json.EventSource")
    op = g(v, "json.source_json.Operation", "json.action")
    if workload not in {"SharePoint", "OneDrive"} and event_source not in {"SharePoint", "OneDrive"}:
        return None
    if not op or not (op.startswith("File") or op.startswith("Folder")):
        return None
    object_id = g(v, "json.source_json.ObjectId")
    zip_name = g(v, "json.source_json.ZipFileName")
    user = g(
        v,
        "json.source_json.UserId",
        "json.source_user",
        "json.source_account",
        "json.user",
        "json.account",
    )
    ip = g(v, "json.source_json.ClientIP", "json.source_ip")
    return {
        "_id": g(v, "json.source_json.Id", "json.entry_id")
        or f"{time_of(v)}|{user}|{op}|{object_id}",
        "Time (UTC)": time_of(v),
        "User": user,
        "Source IP": ip,
        "Operation": op,
        "File": _short_file_name(object_id, zip_name),
        "Site": g(v, "json.source_json.SiteUrl", "json.source_json.Site"),
    }


# name -> (parser, headers)
TABLE_TYPES = {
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


def parse_file(path: str, preferred_kind: str | None = None) -> ParseResult:
    log("Parsing file: %s (preferred=%s)", path, preferred_kind)
    with open(path, newline="", encoding="utf-8-sig", errors="replace") as fh:
        views = [row_view(r) for r in csv.DictReader(fh)]
    log("Loaded %d CSV rows", len(views))

    scored: list[tuple[str, list, list]] = []
    for kind, (parser, headers) in TABLE_TYPES.items():
        recs = [r for r in (parser(v) for v in views) if r]
        log("Matcher %-28s -> %d rows", kind, len(recs))
        if recs:
            scored.append((kind, headers, recs))

    if not scored:
        log("No supported events found in %s", path, level=logging.WARNING)
        return ParseResult(None, [], [])

    scored.sort(key=lambda t: len(t[2]), reverse=True)
    if preferred_kind:
        for item in scored:
            if item[0] == preferred_kind:
                scored = [item] + [x for x in scored if x[0] != preferred_kind]
                break

    kind, headers, recs = scored[0]
    runners_up = [(k, len(r)) for k, _, r in scored[1:] if r]
    recs, dupes = _dedupe(recs)
    for r in recs:
        r.pop("_id", None)
    recs.sort(key=lambda r: r.get("Time (UTC)", ""))
    log(
        "Selected kind=%s rows=%d dupes_removed=%d runners_up=%s",
        kind,
        len(recs),
        dupes,
        runners_up,
    )
    return ParseResult(kind, headers, recs, dupes, runners_up)


# --------------------------------------------------------------------------- #
# AbuseIPDB enrichment
# --------------------------------------------------------------------------- #
ABUSE_COL = "AbuseIPDB"
COUNTRY_COL = "Country"


def is_public(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def _load_abuse_cache() -> dict:
    try:
        with open(abuse_cache_path(), encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def _save_abuse_cache(cache: dict) -> None:
    try:
        with open(abuse_cache_path(), "w", encoding="utf-8") as fh:
            json.dump(cache, fh)
    except OSError:
        pass


def abuse_lookup(ip: str, key: str) -> tuple[str, str]:
    """Returns (score, country_code). score may be 'private' / 'error'."""
    if not is_public(ip):
        return "private", ""
    url = "https://api.abuseipdb.com/api/v2/check?" + urllib.parse.urlencode(
        {"ipAddress": ip, "maxAgeInDays": 90}
    )
    last_err: Exception | None = None
    for attempt in range(3):
        try:
            data = http_json(url, headers={"Key": key}, timeout=20).get("data", {})
            score = str(data.get("abuseConfidenceScore", ""))
            country = str(data.get("countryCode") or "")
            return score, country
        except RuntimeError as e:
            last_err = e
            msg = str(e)
            if "HTTP 429" in msg:
                time.sleep(1.5 * (attempt + 1))
                continue
            if "HTTP 401" in msg or "HTTP 403" in msg:
                raise RuntimeError(
                    f"AbuseIPDB rejected the API key ({mask_key(key)}).\n"
                    f"Config: {config_path()}\n{msg}"
                ) from e
            break
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as e:
            last_err = e
            time.sleep(0.5 * (attempt + 1))
    if last_err:
        raise last_err
    return "error", ""


def enrich_abuseipdb(result: ParseResult, key: str, progress=None) -> int:
    """Adds AbuseIPDB score (+ Country when missing). Returns failed lookup count."""
    if "Source IP" not in result.headers:
        log("AbuseIPDB skipped — no Source IP column")
        return 0
    log("AbuseIPDB enrich start (key=%s)", mask_key(key))

    cfg = load_config()
    try:
        max_workers = max(1, int(cfg.get("abuseipdb", "max_workers", fallback="4")))
    except ValueError:
        max_workers = 4
    try:
        cache_days = max(0, int(cfg.get("abuseipdb", "cache_days", fallback="7")))
    except ValueError:
        cache_days = 7

    ips = sorted({r["Source IP"] for r in result.records if r.get("Source IP")})
    cache = _load_abuse_cache()
    now = time.time()
    max_age = cache_days * 86400
    scores: dict[str, str] = {}
    countries: dict[str, str] = {}
    errors = 0
    done = 0
    to_fetch: list[str] = []

    for ip in ips:
        hit = cache.get(ip)
        if (
            isinstance(hit, dict)
            and hit.get("score") not in (None, "error")
            and max_age
            and now - float(hit.get("ts", 0)) < max_age
        ):
            scores[ip] = str(hit.get("score", ""))
            countries[ip] = str(hit.get("country", ""))
            done += 1
            if progress:
                progress(done, len(ips))
        else:
            to_fetch.append(ip)

    def work(ip: str):
        try:
            score, country = abuse_lookup(ip, key)
            return ip, score, country, None
        except Exception as e:  # noqa: BLE001 — surfaced to GUI as first_error
            return ip, "error", "", e

    first_error = None
    if to_fetch:
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            for ip, score, country, err in pool.map(work, to_fetch):
                scores[ip] = score
                countries[ip] = country
                done += 1
                if err:
                    errors += 1
                    first_error = first_error or err
                elif score != "error":
                    cache[ip] = {"score": score, "country": country, "ts": now}
                if progress:
                    progress(done, len(ips))
        _save_abuse_cache(cache)

    if to_fetch and errors == len(to_fetch) and first_error:
        raise first_error

    if ABUSE_COL not in result.headers:
        result.headers.insert(result.headers.index("Source IP") + 1, ABUSE_COL)
    if COUNTRY_COL not in result.headers:
        # place Country after AbuseIPDB when we can enrich it
        idx = result.headers.index(ABUSE_COL) + 1
        result.headers.insert(idx, COUNTRY_COL)

    for r in result.records:
        ip = r.get("Source IP", "")
        r[ABUSE_COL] = scores.get(ip, "")
        if not r.get(COUNTRY_COL):
            r[COUNTRY_COL] = countries.get(ip, "")
    log(
        "AbuseIPDB enrich done: unique_ips=%d fetched=%d cached=%d errors=%d",
        len(ips),
        len(to_fetch),
        len(ips) - len(to_fetch),
        errors,
    )
    return errors


# --------------------------------------------------------------------------- #
# Groq AI summary
# --------------------------------------------------------------------------- #
def _table_as_tsv(headers: list[str], records: list[dict], limit: int) -> str:
    lines = ["\t".join(headers)]
    for r in records[:limit]:
        lines.append("\t".join(str(r.get(h, "")) for h in headers))
    return "\n".join(lines)


def _groq_message_text(message: dict) -> str:
    content = message.get("content")
    if isinstance(content, str) and content.strip():
        return content.strip()
    if isinstance(content, list):
        parts = []
        for part in content:
            if isinstance(part, dict) and part.get("type") == "text":
                parts.append(str(part.get("text", "")))
            elif isinstance(part, str):
                parts.append(part)
        text = "".join(parts).strip()
        if text:
            return text
    for alt in ("reasoning", "reasoning_content"):
        val = message.get(alt)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return ""


def groq_summarize(result: ParseResult, key: str) -> str:
    """Ask Groq for a concise SOC-report paragraph about the current table."""
    if not result.kind or not result.records:
        raise ValueError("No table data to summarize")

    cfg = load_config()
    configured = (cfg.get("groq", "model", fallback=DEFAULT_GROQ_MODEL) or "").strip()
    models: list[str] = []
    for m in (configured, *GROQ_MODEL_FALLBACKS):
        if m and m not in models:
            models.append(m)
    try:
        max_rows = max(10, int(cfg.get("groq", "max_rows", fallback="200")))
    except ValueError:
        max_rows = 200

    tsv = _table_as_tsv(result.headers, result.records, max_rows)
    omitted = max(0, len(result.records) - max_rows)
    kind = result.kind
    log(
        "Groq summarize start kind=%s rows=%d model=%s key=%s",
        kind,
        len(result.records),
        configured or DEFAULT_GROQ_MODEL,
        mask_key(key),
    )

    if kind == "AD Group Additions":
        focus = (
            "Summarize who added which members to which AD security groups. "
            "Call out unusual actors, privileged/sensitive groups, and volume spikes."
        )
    elif kind == "SharePoint File Activity":
        focus = (
            "Summarize SharePoint/OneDrive file activity: who downloaded or uploaded what, "
            "notable sites/files, volume, and any suspicious patterns."
        )
    else:
        focus = (
            "Summarize failed login activity: top users, source IPs, countries, "
            "AbuseIPDB risk if present, and notable error patterns. "
            "Flag likely brute-force or suspicious geo activity."
        )

    system = (
        "You are a SOC analyst writing a short incident/report note. "
        "Write in clear professional English (Hebrew labels in the data may appear — keep names as-is). "
        "Output exactly ONE continuous paragraph (no title, no bullets, no numbered lists, "
        "no markdown). End with a brief recommended-actions clause in the same paragraph. "
        "No markdown fences. No preamble. Paste-ready for a SOC report."
    )
    user = (
        f"Table type: {kind}\n"
        f"Total rows: {len(result.records)}"
        + (f" (showing first {max_rows}; {omitted} omitted)" if omitted else "")
        + f"\nDuplicates removed earlier: {result.duplicates}\n\n"
        f"Guidance: {focus}\n\nData (TSV):\n{tsv}"
    )

    last_err: Exception | None = None
    for model in models:
        payload = {
            "model": model,
            "temperature": 0.2,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
        }
        try:
            data = http_json(
                "https://api.groq.com/openai/v1/chat/completions",
                headers={
                    "Authorization": f"Bearer {key}",
                    "Content-Type": "application/json",
                },
                data=json.dumps(payload).encode("utf-8"),
                timeout=90,
            )
        except RuntimeError as e:
            last_err = e
            msg = str(e)
            if "model_not_found" in msg or "does not exist" in msg:
                continue
            if "HTTP 401" in msg:
                raise RuntimeError(
                    f"Groq rejected the API key ({mask_key(key)}).\n"
                    f"Config: {config_path()}\n{msg}"
                ) from e
            if "error code: 1010" in msg:
                raise RuntimeError(
                    f"Groq request blocked by Cloudflare.\n{msg}"
                ) from e
            raise
        try:
            text = _groq_message_text(data["choices"][0]["message"])
        except (KeyError, IndexError, TypeError, AttributeError) as e:
            raise RuntimeError(f"Unexpected Groq response: {repr(data)[:400]}") from e
        if text:
            log("Groq summarize ok model=%s chars=%d", model, len(text))
            return text
        last_err = RuntimeError(f"Groq model {model} returned empty content")
        log("Groq empty content from model=%s", model, level=logging.WARNING)
    if last_err:
        log_exception("Groq summary failed", last_err)
        raise RuntimeError(
            f"Groq summary failed (key {mask_key(key)}, config {config_path()}).\n{last_err}"
        ) from last_err
    raise RuntimeError("Groq summary failed: no models available")


# --------------------------------------------------------------------------- #
# Output
# --------------------------------------------------------------------------- #
def write_csv(headers, records, path: str):
    # utf-8-sig so Excel shows accented / Hebrew characters correctly
    with open(path, "w", newline="", encoding="utf-8-sig") as fh:
        w = csv.DictWriter(fh, fieldnames=headers, extrasaction="ignore")
        w.writeheader()
        w.writerows(records)


def to_tsv(headers, records) -> str:
    lines = ["\t".join(headers)]
    lines += ["\t".join(r.get(h, "") for h in headers) for r in records]
    return "\n".join(lines)


def to_html_table(headers, records) -> str:
    cell = "border:1px solid #999;padding:4px 8px;font-family:Calibri,Arial;font-size:11pt;"
    head = "".join(
        f'<th style="{cell}background:#D9E1F2;font-weight:bold;text-align:left;">'
        f"{html.escape(h)}</th>"
        for h in headers
    )
    rows = "".join(
        "<tr>" + "".join(f'<td style="{cell}">{html.escape(r.get(h, ""))}</td>' for h in headers) + "</tr>"
        for r in records
    )
    return (
        '<table style="border-collapse:collapse;">'
        f"<thead><tr>{head}</tr></thead><tbody>{rows}</tbody></table>"
    )


def _build_cf_html(fragment: str) -> bytes:
    """Wrap an HTML fragment in the Windows 'HTML Format' clipboard header."""
    header = (
        "Version:0.9\r\n"
        "StartHTML:{0:010d}\r\n"
        "EndHTML:{1:010d}\r\n"
        "StartFragment:{2:010d}\r\n"
        "EndFragment:{3:010d}\r\n"
    )
    prefix = '<html><head><meta charset="utf-8"></head><body>\r\n<!--StartFragment-->'
    suffix = "<!--EndFragment-->\r\n</body></html>"
    start_html = len(header.format(0, 0, 0, 0).encode("utf-8"))
    start_frag = start_html + len(prefix.encode("utf-8"))
    end_frag = start_frag + len(fragment.encode("utf-8"))
    end_html = end_frag + len(suffix.encode("utf-8"))
    doc = header.format(start_html, end_html, start_frag, end_frag) + prefix + fragment + suffix
    return doc.encode("utf-8")


def copy_html_windows(html_fragment: str, plain_text: str):
    """Put both 'HTML Format' and plain Unicode text on the Windows clipboard."""
    import ctypes
    from ctypes import wintypes

    user32 = ctypes.WinDLL("user32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    user32.OpenClipboard.argtypes = [wintypes.HWND]
    user32.OpenClipboard.restype = wintypes.BOOL
    user32.EmptyClipboard.restype = wintypes.BOOL
    user32.CloseClipboard.restype = wintypes.BOOL
    user32.SetClipboardData.argtypes = [wintypes.UINT, wintypes.HANDLE]
    user32.SetClipboardData.restype = wintypes.HANDLE
    user32.RegisterClipboardFormatW.argtypes = [wintypes.LPCWSTR]
    user32.RegisterClipboardFormatW.restype = wintypes.UINT
    kernel32.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
    kernel32.GlobalAlloc.restype = wintypes.HGLOBAL
    kernel32.GlobalLock.argtypes = [wintypes.HGLOBAL]
    kernel32.GlobalLock.restype = wintypes.LPVOID
    kernel32.GlobalUnlock.argtypes = [wintypes.HGLOBAL]
    kernel32.GlobalFree.argtypes = [wintypes.HGLOBAL]

    GMEM_MOVEABLE = 0x0002
    CF_UNICODETEXT = 13
    cf_html = user32.RegisterClipboardFormatW("HTML Format")

    def put(fmt, data: bytes):
        h = kernel32.GlobalAlloc(GMEM_MOVEABLE, len(data))
        if not h:
            raise OSError("GlobalAlloc failed")
        p = kernel32.GlobalLock(h)
        ctypes.memmove(p, data, len(data))
        kernel32.GlobalUnlock(h)
        if not user32.SetClipboardData(fmt, h):
            kernel32.GlobalFree(h)
            raise OSError("SetClipboardData failed")

    for _ in range(10):  # another app may briefly hold the clipboard
        if user32.OpenClipboard(None):
            break
        time.sleep(0.05)
    else:
        raise OSError("Could not open the clipboard")

    try:
        user32.EmptyClipboard()
        put(cf_html, _build_cf_html(html_fragment) + b"\0")
        put(CF_UNICODETEXT, (plain_text + "\0").encode("utf-16-le"))
    finally:
        user32.CloseClipboard()


# --------------------------------------------------------------------------- #
# GUI
# --------------------------------------------------------------------------- #
def _ask_table_type(parent, options: list[str]) -> str | None:
    """Simple dropdown picker (avoids typing the type name by hand)."""
    import tkinter as tk
    from tkinter import ttk

    win = tk.Toplevel(parent)
    win.title("Choose table type")
    win.transient(parent)
    win.grab_set()
    win.resizable(False, False)
    picked: dict[str, str | None] = {"value": None}
    ttk.Label(win, text="Select which table to build:", padding=10).pack(anchor="w")
    var = tk.StringVar(value=options[0])
    box = ttk.Combobox(win, textvariable=var, values=options, state="readonly", width=40)
    box.pack(padx=10, pady=(0, 10))
    box.focus_set()

    def ok():
        picked["value"] = var.get()
        win.destroy()

    def cancel():
        picked["value"] = None
        win.destroy()

    row = ttk.Frame(win, padding=10)
    row.pack(fill="x")
    ttk.Button(row, text="OK", command=ok).pack(side="right", padx=(4, 0))
    ttk.Button(row, text="Cancel", command=cancel).pack(side="right")
    win.bind("<Return>", lambda *_: ok())
    win.bind("<Escape>", lambda *_: cancel())
    parent.wait_window(win)
    return picked["value"]


def run_gui(initial_file=None):
    import tkinter as tk
    from tkinter import filedialog, messagebox, simpledialog, ttk
    import subprocess

    ensure_config()
    get_logger()

    root = tk.Tk()
    root.title(APP_NAME)
    root.geometry("1180x620")
    root.minsize(900, 420)

    # Slightly denser ttk look
    style = ttk.Style(root)
    try:
        style.theme_use("vista" if "vista" in style.theme_names() else style.theme_use())
    except tk.TclError:
        pass
    style.configure("Treeview", rowheight=24, font=("Segoe UI", 9))
    style.configure("Treeview.Heading", font=("Segoe UI Semibold", 9))
    style.configure("TButton", padding=(8, 4))
    style.configure("Status.TLabel", foreground="#334155")
    style.configure("Hint.TLabel", foreground="#64748b")

    state = {"result": ParseResult(None, [], []), "source": None}
    status = tk.StringVar(value="Open a Rapid7 CSV export (or drag a CSV onto TableMaker.exe).")
    filter_var = tk.StringVar()
    sort_state = {"col": None, "rev": False}
    filter_after = {"id": None}

    top = ttk.Frame(root, padding=(10, 8, 10, 4))
    top.pack(fill="x")
    ttk.Label(top, text=APP_NAME, font=("Segoe UI Semibold", 14)).pack(side="left")
    ttk.Label(
        top,
        text="Rapid7 → clean SOC tables",
        style="Hint.TLabel",
        padding=(10, 0, 0, 0),
    ).pack(side="left")

    bar = ttk.Frame(root, padding=(10, 4, 10, 6))
    bar.pack(fill="x")

    frame = ttk.Frame(root, padding=(10, 0, 10, 0))
    frame.pack(fill="both", expand=True)
    tree = ttk.Treeview(frame, show="headings")
    vsb = ttk.Scrollbar(frame, orient="vertical", command=tree.yview)
    hsb = ttk.Scrollbar(frame, orient="horizontal", command=tree.xview)
    tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)
    tree.tag_configure("odd", background="#f8fafc")
    tree.tag_configure("even", background="#ffffff")
    tree.grid(row=0, column=0, sticky="nsew")
    vsb.grid(row=0, column=1, sticky="ns")
    hsb.grid(row=1, column=0, sticky="ew")
    frame.rowconfigure(0, weight=1)
    frame.columnconfigure(0, weight=1)

    WIDTHS = {
        "Time (UTC)": 150,
        "Source IP": 130,
        "Country": 70,
        ABUSE_COL: 80,
        "Error": 280,
        "Added By": 160,
        "Added Member": 200,
        "Group": 200,
        "Operation": 130,
        "File": 260,
        "Site": 220,
        "User": 180,
    }

    def headers():
        return state["result"].headers

    def visible_records():
        q = filter_var.get().strip().lower()
        recs = state["result"].records
        if not q:
            return recs
        return [r for r in recs if any(q in str(v).lower() for v in r.values())]

    def setup_columns():
        hs = headers()
        tree["columns"] = hs
        for h in hs:
            tree.heading(h, text=h, command=lambda c=h: sort_by(c))
            tree.column(h, width=WIDTHS.get(h, 220), anchor="w")

    def refresh():
        tree.delete(*tree.get_children())
        recs = visible_records()
        for i, r in enumerate(recs):
            tree.insert(
                "",
                "end",
                values=[r.get(h, "") for h in headers()],
                tags=("odd" if i % 2 else "even",),
            )
        res = state["result"]
        src = os.path.basename(state["source"]) if state["source"] else ""
        extra = f"  ·  {res.duplicates} duplicates removed" if res.duplicates else ""
        if res.kind:
            status.set(
                f"{res.kind}  ·  {src}  ·  showing {len(recs)} / {len(res.records)} rows{extra}"
            )
        else:
            status.set("Open a Rapid7 CSV export (or drag a CSV onto TableMaker.exe).")
        root.title(f"{APP_NAME} — {res.kind}" if res.kind else APP_NAME)
        has_table = bool(res.kind and res.records)
        for btn in (export_btn, copy_btn, copy_excel_btn):
            btn.state(["!disabled"] if has_table else ["disabled"])
        abuse_btn.state(["!disabled"] if "Source IP" in headers() else ["disabled"])
        ai_btn.state(["!disabled"] if has_table else ["disabled"])

    def sort_by(col):
        rev = sort_state["col"] == col and not sort_state["rev"]

        def key(r):
            val = r.get(col, "")
            return (0, int(val)) if str(val).isdigit() else (1, str(val).lower())

        state["result"].records.sort(key=key, reverse=rev)
        sort_state.update(col=col, rev=rev)
        refresh()

    def load(path, preferred_kind=None):
        try:
            res = parse_file(path, preferred_kind=preferred_kind)
        except OSError as e:
            log_exception("Failed to read file", e)
            messagebox.showerror("Error", f"Failed to read file:\n{e}\n\nSee log:\n{log_path()}")
            return
        except Exception as e:  # noqa: BLE001
            log_exception("Failed to parse file", e)
            messagebox.showerror("Error", f"Failed to parse file:\n{e}\n\nSee log:\n{log_path()}")
            return
        if not res.kind:
            log("GUI load: unknown export %s", path, level=logging.WARNING)
            messagebox.showwarning(
                "Unknown export",
                "No supported events found.\n\nSupported:\n"
                "• AD group additions (4728 / 4732 / 4756)\n"
                "• M365 failed logins\n"
                "• FortiGate VPN failed logins\n"
                "• SharePoint / OneDrive file activity",
            )
            return
        if res.runners_up and preferred_kind is None:
            others = ", ".join(f"{k} ({n})" for k, n in res.runners_up)
            choice = messagebox.askyesnocancel(
                "Multiple export types",
                f"Best match: {res.kind} ({len(res.records)} rows).\n"
                f"Also matched: {others}.\n\n"
                f"Yes = keep {res.kind}\n"
                f"No = pick another type\n"
                f"Cancel = abort",
            )
            if choice is None:
                return
            if choice is False:
                options = [res.kind] + [k for k, _ in res.runners_up]
                pick = _ask_table_type(root, options)
                if not pick:
                    return
                if pick != res.kind:
                    load(path, preferred_kind=pick)
                    return
        state["result"], state["source"] = res, path
        log("GUI loaded %s as %s (%d rows)", path, res.kind, len(res.records))
        sort_state.update(col=None, rev=False)
        setup_columns()
        refresh()

    def open_file():
        path = filedialog.askopenfilename(
            title="Select CSV export", filetypes=[("CSV files", "*.csv"), ("All files", "*.*")]
        )
        if path:
            load(path)

    def export_csv():
        recs = visible_records()
        if not recs:
            messagebox.showinfo("Nothing to export", "The table is empty.")
            return
        default = "table.csv"
        if state["source"]:
            default = os.path.splitext(os.path.basename(state["source"]))[0] + "_table.csv"
        path = filedialog.asksaveasfilename(
            defaultextension=".csv", initialfile=default, filetypes=[("CSV files", "*.csv")]
        )
        if path:
            write_csv(headers(), recs, path)
            status.set(f"Exported {len(recs)} rows to {path}")

    def copy_table():
        """Copy as a formatted table (Word / Outlook / Teams / email)."""
        recs = visible_records()
        if sys.platform != "win32":
            copy_excel()
            status.set("HTML copy is Windows-only — copied as tab-separated text instead")
            return
        try:
            copy_html_windows(to_html_table(headers(), recs), to_tsv(headers(), recs))
        except OSError as e:
            messagebox.showerror("Clipboard error", str(e))
            return
        status.set(f"Copied {len(recs)} rows as a table (paste into Word / Outlook / Teams)")

    def copy_excel():
        """Copy as tab-separated text (Excel)."""
        recs = visible_records()
        root.clipboard_clear()
        root.clipboard_append(to_tsv(headers(), recs))
        status.set(f"Copied {len(recs)} rows for Excel")

    def ask_and_save_key(name: str, title: str, prompt: str) -> str:
        key = get_api_key(name)
        if key:
            status.set(f"Using {name} key {mask_key(key)} from {os.path.basename(config_path())}")
            return key
        key = simpledialog.askstring(
            title,
            f"{prompt}\n\nExpected file:\n{config_path()}",
            parent=root,
            show="*",
        )
        if not key:
            return ""
        save_api_key(name, key)
        return _clean_key(key)

    def run_abuseipdb():
        if "Source IP" not in headers():
            messagebox.showinfo(
                "AbuseIPDB",
                "AbuseIPDB works on failed-login tables that have a Source IP column.",
            )
            return
        key = ask_and_save_key(
            "abuseipdb",
            "AbuseIPDB API key",
            "Enter your AbuseIPDB API key.\nIt will be saved in config.ini next to the EXE.",
        )
        if not key:
            return
        abuse_btn.state(["disabled"])
        ai_btn.state(["disabled"])
        status.set(f"AbuseIPDB lookup with key {mask_key(key)}...")

        def progress(done, total):
            root.after(0, lambda: status.set(f"AbuseIPDB: {done}/{total} IPs checked..."))

        def worker():
            try:
                errors = enrich_abuseipdb(state["result"], key, progress)
                err = None
            except Exception as e:  # noqa: BLE001
                errors, err = 0, e
            root.after(0, lambda: done(errors, err))

        def done(errors, err):
            if err:
                messagebox.showerror(
                    "AbuseIPDB error",
                    f"Lookup failed:\n{err}\n\nConfig file:\n{config_path()}",
                )
                refresh()
                return
            setup_columns()
            refresh()
            if errors:
                messagebox.showwarning(
                    "AbuseIPDB", f"{errors} IP(s) could not be checked (shown as 'error')."
                )
            else:
                status.set(f"AbuseIPDB enrichment done ({len(state['result'].records)} rows)")

        threading.Thread(target=worker, daemon=True).start()

    def show_summary_window(text: str):
        win = tk.Toplevel(root)
        win.title("AI Summary — one paragraph")
        win.geometry("720x320")
        ttk.Label(
            win,
            text="Paste-ready SOC note (single paragraph)",
            style="Hint.TLabel",
            padding=(10, 8, 10, 0),
        ).pack(anchor="w")
        txt = tk.Text(win, wrap="word", font=("Segoe UI", 11), padx=6, pady=6)
        txt.pack(fill="both", expand=True, padx=10, pady=8)
        txt.insert("1.0", text)
        txt.focus_set()

        def copy_summary():
            body = txt.get("1.0", "end-1c")
            root.clipboard_clear()
            root.clipboard_append(body)
            status.set("AI summary copied to clipboard")

        btn_row = ttk.Frame(win, padding=(10, 0, 10, 10))
        btn_row.pack(fill="x")
        ttk.Button(btn_row, text="Copy summary", command=copy_summary).pack(side="left")
        ttk.Button(btn_row, text="Close", command=win.destroy).pack(side="right")

    def run_ai_summary():
        if not state["result"].records:
            messagebox.showinfo("Nothing to summarize", "Load a table first.")
            return
        key = ask_and_save_key(
            "groq",
            "Groq API key",
            "Enter your Groq API key.\nIt will be saved in config.ini next to the EXE.",
        )
        if not key:
            return
        abuse_btn.state(["disabled"])
        ai_btn.state(["disabled"])
        status.set(f"Groq summary with key {mask_key(key)}...")

        # Summarize the filtered view when a filter is active
        snapshot = ParseResult(
            state["result"].kind,
            list(state["result"].headers),
            list(visible_records()),
            state["result"].duplicates,
        )

        def worker():
            try:
                text = groq_summarize(snapshot, key)
                err = None
            except Exception as e:  # noqa: BLE001
                text, err = "", e
            root.after(0, lambda: done(text, err))

        def done(text, err):
            refresh()
            if err:
                messagebox.showerror(
                    "Groq error",
                    f"Summary failed:\n{err}\n\nConfig file:\n{config_path()}",
                )
                return
            status.set("AI summary ready")
            show_summary_window(text)

        threading.Thread(target=worker, daemon=True).start()

    def on_filter_change(*_):
        aid = filter_after.get("id")
        if aid is not None:
            root.after_cancel(aid)
        filter_after["id"] = root.after(200, refresh)

    def clear_filter():
        filter_var.set("")

    def open_log():
        path = log_path()
        get_logger()  # ensure file exists
        try:
            if sys.platform == "win32":
                os.startfile(path)  # type: ignore[attr-defined]
            else:
                subprocess.Popen(["xdg-open", path])
        except OSError as e:
            messagebox.showerror("Log", f"Could not open log:\n{path}\n\n{e}")

    def _toolbar_sep(parent):
        ttk.Separator(parent, orient="vertical").pack(side="left", fill="y", padx=8, pady=2)

    ttk.Button(bar, text="Open CSV…", command=open_file).pack(side="left")
    export_btn = ttk.Button(bar, text="Export…", command=export_csv)
    export_btn.pack(side="left", padx=(4, 0))
    _toolbar_sep(bar)
    copy_btn = ttk.Button(bar, text="Copy for Word", command=copy_table)
    copy_btn.pack(side="left")
    copy_excel_btn = ttk.Button(bar, text="Copy for Excel", command=copy_excel)
    copy_excel_btn.pack(side="left", padx=(4, 0))
    _toolbar_sep(bar)
    abuse_btn = ttk.Button(bar, text="AbuseIPDB", command=run_abuseipdb)
    abuse_btn.pack(side="left")
    ai_btn = ttk.Button(bar, text="AI Summary", command=run_ai_summary)
    ai_btn.pack(side="left", padx=(4, 0))
    _toolbar_sep(bar)
    ttk.Label(bar, text="Filter").pack(side="left")
    ttk.Entry(bar, textvariable=filter_var, width=28).pack(side="left", padx=(4, 0))
    ttk.Button(bar, text="Clear", command=clear_filter, width=6).pack(side="left", padx=(4, 0))
    ttk.Button(bar, text="Open log", command=open_log).pack(side="right")
    filter_var.trace_add("write", on_filter_change)
    for btn in (export_btn, copy_btn, copy_excel_btn, abuse_btn, ai_btn):
        btn.state(["disabled"])

    status_bar = ttk.Frame(root, padding=(10, 6, 10, 8))
    status_bar.pack(fill="x")
    ttk.Label(status_bar, textvariable=status, style="Status.TLabel", anchor="w").pack(fill="x")

    if initial_file:
        root.after(100, lambda: load(initial_file))
    root.mainloop()


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #
def main():
    ensure_config()
    get_logger()
    ap = argparse.ArgumentParser(description="Turn Rapid7 CSV exports into report tables.")
    ap.add_argument("input", nargs="?", help="CSV export file")
    ap.add_argument("-o", "--output", help="Write result to this CSV (CLI mode, no GUI)")
    ap.add_argument("--abuseipdb", action="store_true", help="Add AbuseIPDB scores (login tables)")
    ap.add_argument("--ai-summary", action="store_true", help="Print a Groq SOC summary to stdout")
    ap.add_argument(
        "--type",
        choices=list(TABLE_TYPES.keys()),
        help="Force a specific table type instead of auto-detect",
    )
    args = ap.parse_args()

    if args.input and args.output:
        try:
            res = parse_file(args.input, preferred_kind=args.type)
        except OSError as e:
            notify_error("Table Maker", f"Failed to read file:\n{e}")
            sys.exit(1)
        except Exception as e:  # noqa: BLE001
            notify_error("Table Maker", f"Failed to parse file:\n{e}")
            sys.exit(1)

        if not res.kind:
            notify_error(
                "Table Maker",
                "No supported events found.\nSupported: AD group additions, "
                "M365 failed logins, FortiGate VPN failed logins, "
                "SharePoint / OneDrive file activity.",
            )
            sys.exit(2)

        if res.runners_up and not args.type:
            others = ", ".join(f"{k} ({n})" for k, n in res.runners_up)
            if sys.stdout:
                print(
                    f"Note: also matched {others}. "
                    f"Using {res.kind}. Pass --type to override.",
                    file=sys.stderr,
                )

        if args.abuseipdb:
            key = get_api_key("abuseipdb")
            if not key:
                notify_error(
                    "Table Maker",
                    "No AbuseIPDB key: set ABUSEIPDB_API_KEY or config.ini [api_keys] abuseipdb=",
                )
                sys.exit(3)
            try:
                enrich_abuseipdb(res, key)
            except Exception as e:  # noqa: BLE001
                notify_error("Table Maker", f"AbuseIPDB failed:\n{e}")
                sys.exit(4)

        try:
            write_csv(res.headers, res.records, args.output)
        except OSError as e:
            notify_error("Table Maker", f"Failed to write output:\n{e}")
            sys.exit(1)

        if sys.stdout:
            print(f"Type: {res.kind}  ({res.duplicates} duplicates removed)")
            print(to_tsv(res.headers, res.records))
            print(f"\n{len(res.records)} rows written to {args.output}")

        if args.ai_summary:
            key = get_api_key("groq")
            if not key:
                notify_error(
                    "Table Maker",
                    "No Groq key: set GROQ_API_KEY or config.ini [api_keys] groq=",
                )
                sys.exit(5)
            try:
                summary = groq_summarize(res, key)
            except Exception as e:  # noqa: BLE001
                notify_error("Table Maker", f"Groq summary failed:\n{e}")
                sys.exit(6)
            if sys.stdout:
                print("\n--- AI Summary ---\n")
                print(summary)
        return

    run_gui(args.input)


if __name__ == "__main__":
    main()
