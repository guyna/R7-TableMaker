"""Groq SOC-report paragraph summarization."""

from __future__ import annotations

import json
import logging
import re

from tablemaker.config import (
    DEFAULT_GROQ_MODEL,
    GROQ_MODEL_FALLBACKS,
    groq_redact_enabled,
    load_config,
    mask_key,
)
from tablemaker.httputil import http_json
from tablemaker.logutil import log, log_exception
from tablemaker.parsers import ParseResult
from tablemaker.paths import config_path

_EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_ACCT_RE = re.compile(r"\b[\w.-]+\\[\w.-]+\b")


def redact_sensitive(text: str) -> str:
    """Mask emails, IPv4s, and DOMAIN\\user before sending to a cloud LLM."""
    text = _EMAIL_RE.sub("[EMAIL]", text)
    text = _IPV4_RE.sub("[IP]", text)
    text = _ACCT_RE.sub("[ACCOUNT]", text)
    return text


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

    public_headers = [h for h in result.headers if not h.startswith("_")]
    tsv = _table_as_tsv(public_headers, result.records, max_rows)
    if groq_redact_enabled():
        tsv = redact_sensitive(tsv)
        log("Groq TSV redacted before upload")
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

    redact_note = (
        " Identifiers in the data may be redacted as [EMAIL]/[IP]/[ACCOUNT]."
        if groq_redact_enabled()
        else ""
    )
    system = (
        "You are a SOC analyst writing a short incident/report note. "
        "Write in clear professional English (Hebrew labels in the data may appear — keep names as-is). "
        "Output exactly ONE continuous paragraph (no title, no bullets, no numbered lists, "
        "no markdown). End with a brief recommended-actions clause in the same paragraph. "
        "No markdown fences. No preamble. Paste-ready for a SOC report."
        + redact_note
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
                raise RuntimeError(f"Groq request blocked by Cloudflare.\n{msg}") from e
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
