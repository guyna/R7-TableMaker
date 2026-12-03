"""Microsoft 365 / Entra failed login events."""

from __future__ import annotations

from tablemaker.helpers import g, time_of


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
    t = time_of(v)
    return {
        "_id": g(v, "json.source_json.Id", "json.entry_id"),
        "_time_utc": t,
        "Time (UTC)": t,
        "User": g(v, "json.account", "json.source_json.UserId", "json.user"),
        "Source IP": g(v, "json.source_ip", "json.source_json.ClientIP"),
        "Country": g(v, "json.geoip_country_code", "json.geoip_country_name"),
        "Error": err or num or result,
    }
