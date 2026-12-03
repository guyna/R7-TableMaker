"""
Backward-compatible entry point for PyInstaller and older imports.

Prefer:  python -m tablemaker
"""

from __future__ import annotations

# Re-export public API expected by tests / scripts
from tablemaker import APP_NAME, EXE_NAME, USER_AGENT, __version__
from tablemaker.config import (
    DEFAULT_CONFIG,
    DEFAULT_GROQ_MODEL,
    GROQ_MODEL_FALLBACKS,
    ensure_config,
    get_api_key,
    load_config,
    mask_key,
    save_api_key,
)
from tablemaker.enrichment import (
    ABUSE_COL,
    COUNTRY_COL,
    enrich_abuseipdb,
    groq_summarize,
    is_public,
    redact_sensitive,
)
from tablemaker.export import copy_html_windows, to_html_table, to_markdown, to_tsv, write_csv
from tablemaker.helpers import (
    cn_from_dn,
    flatten,
    format_time,
    g,
    join_domain,
    kv,
    notify_error,
    row_view,
    time_of,
)
from tablemaker.logutil import get_logger, log, log_exception
from tablemaker.parsers import TABLE_TYPES, ParseResult, parse_file
from tablemaker.parsers.ad import parse_ad_group_add
from tablemaker.parsers.forti import parse_forti_failed
from tablemaker.parsers.m365 import parse_m365_failed
from tablemaker.parsers.sharepoint import parse_sharepoint_file
from tablemaker.paths import (
    abuse_cache_path,
    app_dir,
    config_path,
    legacy_key_path,
    log_path,
)
from tablemaker.cli import main


def run_gui(initial_file=None):
    from tablemaker.gui import run_gui as _run_gui

    return _run_gui(initial_file)


__all__ = [
    "APP_NAME",
    "EXE_NAME",
    "USER_AGENT",
    "__version__",
    "main",
    "parse_file",
    "ParseResult",
    "TABLE_TYPES",
    "parse_ad_group_add",
    "parse_m365_failed",
    "parse_forti_failed",
    "parse_sharepoint_file",
    "row_view",
    "cn_from_dn",
    "format_time",
    "run_gui",
]

if __name__ == "__main__":
    main()
