"""FortiGate SSL-VPN failed login events."""

from __future__ import annotations

from tablemaker.helpers import g, kv, time_of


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
    failed = (
        result.startswith("FAIL")
        or "fail" in action.lower()
        or kv(line, "status") == "failure"
    )
    if not failed:
        return None
    user = g(v, "json.account", "json.user") or kv(line, "user")
    ip = g(v, "json.source_ip") or kv(line, "remip") or kv(line, "srcip")
    t = time_of(v)
    return {
        "_id": g(v, "json.entry_id") or f"{t}|{user}|{ip}|{action}",
        "_time_utc": t,
        "Time (UTC)": t,
        "User": user,
        "Source IP": ip,
        "Country": g(v, "json.geoip_country_code", "json.geoip_country_name")
        or kv(line, "srccountry"),
    }
