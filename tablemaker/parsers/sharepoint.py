"""SharePoint / OneDrive file & folder audit events."""

from __future__ import annotations

from urllib.parse import unquote

from tablemaker.helpers import g, time_of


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
    if workload not in {"SharePoint", "OneDrive"} and event_source not in {
        "SharePoint",
        "OneDrive",
    }:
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
    t = time_of(v)
    return {
        "_id": g(v, "json.source_json.Id", "json.entry_id")
        or f"{t}|{user}|{op}|{object_id}",
        "_time_utc": t,
        "Time (UTC)": t,
        "User": user,
        "Source IP": ip,
        "Operation": op,
        "File": _short_file_name(object_id, zip_name),
        "Site": g(v, "json.source_json.SiteUrl", "json.source_json.Site"),
    }
