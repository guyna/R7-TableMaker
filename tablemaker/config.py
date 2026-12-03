"""config.ini loading and API-key resolution."""

from __future__ import annotations

import configparser
import os

from tablemaker import __version__
from tablemaker.paths import app_dir, config_path, legacy_key_path

DEFAULT_GROQ_MODEL = "qwen/qwen3.8-27b"
GROQ_MODEL_FALLBACKS = (
    "qwen/qwen3.8-27b",
    "openai/gpt-oss-20b",
    "openai/gpt-oss-120b",
)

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
; Max cached IPs (oldest dropped first)
cache_max_entries = 5000

[groq]
; OpenAI-compatible chat model on Groq
model = {DEFAULT_GROQ_MODEL}
max_rows = 200
; Redact emails / IPs / DOMAIN\\user before sending table data to Groq
redact = true

[display]
; Time column timezone: UTC or an IANA name (e.g. Asia/Jerusalem)
timezone = UTC

[logging]
; DEBUG / INFO / WARNING / ERROR — written to tablemaker.log
level = INFO
"""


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
    for section, defaults in (
        ("api_keys", {}),
        ("abuseipdb", {}),
        ("groq", {}),
        ("display", {"timezone": "UTC"}),
        ("logging", {"level": "INFO"}),
    ):
        if section not in cfg:
            cfg[section] = defaults
    return cfg


def save_config(cfg: configparser.ConfigParser) -> None:
    with open(config_path(), "w", encoding="utf-8") as fh:
        cfg.write(fh)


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
    save_config(cfg)


def mask_key(key: str) -> str:
    key = _clean_key(key)
    if len(key) <= 8:
        return "***"
    return f"{key[:4]}…{key[-4:]}"


def get_display_timezone() -> str:
    cfg = load_config()
    tz = (cfg.get("display", "timezone", fallback="UTC") or "UTC").strip()
    return tz or "UTC"


def set_display_timezone(tz: str) -> None:
    cfg = load_config()
    if "display" not in cfg:
        cfg["display"] = {}
    cfg["display"]["timezone"] = (tz or "UTC").strip() or "UTC"
    save_config(cfg)


def groq_redact_enabled() -> bool:
    cfg = load_config()
    raw = (cfg.get("groq", "redact", fallback="true") or "true").strip().lower()
    return raw in {"1", "true", "yes", "on"}


def set_groq_redact(enabled: bool) -> None:
    cfg = load_config()
    if "groq" not in cfg:
        cfg["groq"] = {}
    cfg["groq"]["redact"] = "true" if enabled else "false"
    save_config(cfg)


def set_groq_model(model: str) -> None:
    cfg = load_config()
    if "groq" not in cfg:
        cfg["groq"] = {}
    cfg["groq"]["model"] = (model or DEFAULT_GROQ_MODEL).strip()
    save_config(cfg)


def config_summary() -> str:
    """Short human-readable config location for dialogs."""
    return f"{config_path()}  (v{__version__}, app_dir={app_dir()})"
