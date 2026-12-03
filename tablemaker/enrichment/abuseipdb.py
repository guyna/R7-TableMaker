"""AbuseIPDB enrichment with on-disk cache."""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from ipaddress import ip_address

from tablemaker.config import load_config, mask_key
from tablemaker.httputil import http_json
from tablemaker.logutil import log
from tablemaker.parsers import ParseResult
from tablemaker.paths import abuse_cache_path, config_path

ABUSE_COL = "AbuseIPDB"
COUNTRY_COL = "Country"


def is_public(ip: str) -> bool:
    try:
        return ip_address(ip).is_global
    except ValueError:
        return False


def _load_abuse_cache() -> dict:
    try:
        with open(abuse_cache_path(), encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def _prune_cache(cache: dict, max_entries: int, max_age: float, now: float) -> dict:
    """Drop expired entries, then oldest if over max_entries."""
    kept = {}
    for ip, hit in cache.items():
        if not isinstance(hit, dict):
            continue
        ts = float(hit.get("ts", 0))
        if max_age and now - ts >= max_age:
            continue
        kept[ip] = hit
    if max_entries and len(kept) > max_entries:
        ordered = sorted(kept.items(), key=lambda kv: float(kv[1].get("ts", 0)), reverse=True)
        kept = dict(ordered[:max_entries])
    return kept


def _save_abuse_cache(cache: dict, max_entries: int = 5000, max_age: float = 0) -> None:
    try:
        now = time.time()
        pruned = _prune_cache(cache, max_entries, max_age, now)
        with open(abuse_cache_path(), "w", encoding="utf-8") as fh:
            json.dump(pruned, fh)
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
    try:
        cache_max = max(100, int(cfg.get("abuseipdb", "cache_max_entries", fallback="5000")))
    except ValueError:
        cache_max = 5000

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
        _save_abuse_cache(cache, max_entries=cache_max, max_age=max_age)

    if to_fetch and errors == len(to_fetch) and first_error:
        raise first_error

    if ABUSE_COL not in result.headers:
        result.headers.insert(result.headers.index("Source IP") + 1, ABUSE_COL)
    if COUNTRY_COL not in result.headers:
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
